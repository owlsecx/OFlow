from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import pwd
import time

from .flow_model import Flow

# ═══════════════════════════════════════════════════════════════
# PROCESS ↔ SOCKET MAP  (/proc/<pid>/fd → socket:[inode])
# ═══════════════════════════════════════════════════════════════


class ProcInfo:
    __slots__ = ("pid", "name", "cmdline", "uid", "user", "ppid", "start", "exe")

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.name = ""
        self.cmdline = ""
        self.uid = -1
        self.user = ""
        self.ppid = 0
        self.start: Optional[float] = None
        self.exe = ""

_UID_CACHE: Dict[int, str] = {}

def uid_name(uid: int) -> str:
    if uid < 0:
        return ""
    if uid not in _UID_CACHE:
        try:
            _UID_CACHE[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _UID_CACHE[uid] = str(uid)
    return _UID_CACHE[uid]

def _boot_time() -> Optional[float]:
    try:
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
    except OSError:
        pass
    return None

_CLK_TCK = 100
try:
    _CLK_TCK = os.sysconf("SC_CLK_TCK")  # type: ignore[attr-defined]
except (ValueError, OSError, AttributeError):
    pass

def read_proc_info(pid: int) -> ProcInfo:
    pi = ProcInfo(pid)
    base = Path(f"/proc/{pid}")
    try:
        raw = (base / "cmdline").read_bytes()
        pi.cmdline = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    except OSError:
        pass
    try:
        stat = (base / "stat").read_text()
        rp = stat.rfind(")")
        pi.name = stat[stat.find("(") + 1: rp]
        fields = stat[rp + 2:].split()
        pi.ppid = int(fields[1])
        bt = _boot_time()
        if bt is not None:
            pi.start = bt + int(fields[19]) / float(_CLK_TCK)
    except (OSError, ValueError, IndexError):
        pass
    try:
        for line in (base / "status").read_text().splitlines():
            if line.startswith("Uid:"):
                pi.uid = int(line.split()[1])
                pi.user = uid_name(pi.uid)
                break
    except (OSError, ValueError, IndexError):
        pass
    try:
        pi.exe = os.readlink(base / "exe")
    except OSError:
        pass
    if not pi.name and pi.cmdline:
        pi.name = os.path.basename(pi.cmdline.split()[0])
    return pi

def build_inode_map() -> Tuple[Dict[int, Tuple[int, float]], int, int]:
    """Return {inode: (pid, fd_mtime)}, scanned pid count, denied pid count."""
    inode_map: Dict[int, Tuple[int, float]] = {}
    scanned = denied = 0
    try:
        pids = [int(d) for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return inode_map, 0, 0
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue
        scanned += 1
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:["):
                try:
                    ino = int(target[8:-1])
                except ValueError:
                    continue
                if ino not in inode_map:
                    try:
                        mt = os.lstat(f"{fd_dir}/{fd}").st_mtime
                    except OSError:
                        mt = 0.0
                    inode_map[ino] = (pid, mt)
    return inode_map, scanned, denied

def attach_processes(flows: List[Flow]) -> Dict[str, int]:
    """Join flows with their owning processes via socket inode."""
    stats = {"scanned": 0, "denied": 0, "matched": 0}
    need = [f for f in flows if f.inode and not f.pid]
    if not need:
        for f in flows:
            if f.uid >= 0 and not f.user:
                f.user = uid_name(f.uid)
        return stats
    inode_map, stats["scanned"], stats["denied"] = build_inode_map()
    cache: Dict[int, ProcInfo] = {}
    now = time.time()
    for f in flows:
        if f.uid >= 0 and not f.user:
            f.user = uid_name(f.uid)
        if not f.inode or f.pid:
            continue
        hit = inode_map.get(f.inode)
        if not hit:
            continue
        pid, fd_mtime = hit
        if pid not in cache:
            cache[pid] = read_proc_info(pid)
        pi = cache[pid]
        f.pid = pid
        f.process = pi.name
        f.cmdline = pi.cmdline
        if not f.user:
            f.user = pi.user
        # /proc fd mtimes are unreliable (set on first lookup), so the owning
        # process start time is used as an upper bound for session age
        if pi.start:
            f.age = max(0.0, now - pi.start)
        elif fd_mtime:
            f.age = max(0.0, now - fd_mtime)
        stats["matched"] += 1
    return stats

def enrich_from_pid(flows: List[Flow]) -> None:
    """For ss/netstat input that already carries a pid, add cmdline/age."""
    cache: Dict[int, ProcInfo] = {}
    now = time.time()
    for f in flows:
        if not f.pid or f.cmdline:
            continue
        if not Path(f"/proc/{f.pid}").exists():
            continue
        if f.pid not in cache:
            cache[f.pid] = read_proc_info(f.pid)
        pi = cache[f.pid]
        f.cmdline = pi.cmdline
        if not f.process:
            f.process = pi.name
        if not f.user:
            f.user = pi.user
        if f.age is None and pi.start:
            f.age = max(0.0, now - pi.start)

def process_socket_map(flows: List[Flow]) -> List[Dict[str, Any]]:
    """Group flows by owning process."""
    groups: Dict[Tuple[int, str], Dict[str, Any]] = OrderedDict()
    for f in flows:
        k = (f.pid, f.process or "-")
        g = groups.get(k)
        if g is None:
            g = {"pid": f.pid, "process": f.process or "-", "user": f.user,
                 "cmdline": f.cmdline, "listen": [], "established": 0, "other": 0,
                 "remotes": set(), "protos": set()}
            groups[k] = g
        g["protos"].add(f.proto)
        if f.is_listener:
            g["listen"].append(f"{f.proto}/{f.lport}")
        elif f.is_established:
            g["established"] += 1
            g["remotes"].add(f.raddr)
        else:
            g["other"] += 1
    out = []
    for g in groups.values():
        g["remotes"] = sorted(g["remotes"])
        g["protos"] = sorted(g["protos"])
        g["listen"] = sorted(set(g["listen"]), key=lambda s: (s.split("/")[0],
                                                               int(s.split("/")[1])))
        out.append(g)
    out.sort(key=lambda g: (-(len(g["listen"]) + g["established"]), g["process"]))
    return out
