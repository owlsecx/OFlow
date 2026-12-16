from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import shutil
import socket
import subprocess
import sys
import time

from .identity_constants import __tool__, __version__
from .config import CONFIG
from .flow_model import Flow
from .process_socket import attach_processes, enrich_from_pid, uid_name
from .procnet_parser import read_proc_net
from .save_clipboard import read_text_file
from .ss_netstat import parse_dump, parse_netstat_text, parse_ss_text
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# COLLECTORS  (live system — read only)
# ═══════════════════════════════════════════════════════════════


def run_tool(cmd: List[str], timeout: int = 15) -> Tuple[Optional[str], str]:
    """Run an external read-only tool. Returns (stdout, note)."""
    exe = shutil.which(cmd[0])
    if not exe:
        return None, f"{cmd[0]} not installed"
    try:
        cp = subprocess.run([exe] + cmd[1:], capture_output=True, timeout=timeout,
                            text=True, errors="replace")
    except subprocess.TimeoutExpired:
        return None, f"{cmd[0]} timed out after {timeout}s"
    except OSError as e:
        return None, f"{cmd[0]} failed: {e}"
    if cp.returncode != 0 and not cp.stdout.strip():
        return None, f"{cmd[0]} exit {cp.returncode}: {cp.stderr.strip()[:120]}"
    note = ""
    if cp.stderr.strip():
        note = cp.stderr.strip().splitlines()[0][:120]
    return cp.stdout, note

class Snapshot:
    """A collection of flows plus provenance metadata."""

    def __init__(self, flows: List[Flow], source: str, notes: Optional[List[str]] = None):
        self.flows  = flows
        self.source = source
        self.notes  = notes or []
        self.taken  = stamp(CONFIG.get("utc_timestamps", False))
        self.epoch  = time.time()
        self.host   = socket.gethostname()
        self.proc_stats: Dict[str, int] = {}

    def to_dict(self) -> Dict[str, Any]:
        return {"tool": __tool__, "version": __version__, "host": self.host,
                "taken": self.taken, "epoch": self.epoch, "source": self.source,
                "notes": self.notes, "proc_stats": self.proc_stats,
                "count": len(self.flows), "flows": [f.to_dict() for f in self.flows]}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Snapshot":
        flows = [Flow.from_dict(x) for x in d.get("flows", []) if isinstance(x, dict)]
        s = cls(flows, str(d.get("source", "baseline")), list(d.get("notes", [])))
        s.taken = str(d.get("taken", s.taken))
        s.epoch = float(d.get("epoch", s.epoch) or s.epoch)
        s.host  = str(d.get("host", s.host))
        return s

def _dedupe(flows: List[Flow]) -> List[Flow]:
    seen = set()
    out = []
    for f in flows:
        k = (f.proto, f.laddr, f.lport, f.raddr, f.rport, f.state, f.inode)
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def collect(source: str = "auto", resolve: Optional[bool] = None) -> Snapshot:
    """Collect live flows from the requested source, falling back gracefully."""
    if resolve is None:
        resolve = bool(CONFIG.get("resolve_processes", True))
    v6  = bool(CONFIG.get("include_ipv6", True))
    udp = bool(CONFIG.get("include_udp", True))
    notes: List[str] = []
    order = {"auto": ["proc", "ss", "netstat"], "proc": ["proc", "ss", "netstat"],
             "ss": ["ss", "proc", "netstat"], "netstat": ["netstat", "proc", "ss"]}
    for src in order.get(source, order["auto"]):
        flows: List[Flow] = []
        if src == "proc":
            if not Path("/proc/net/tcp").exists():
                notes.append("/proc/net not available on this system")
                continue
            flows, n = read_proc_net(v6, udp)
            notes.extend(n)
        elif src == "ss":
            args = ["ss", "-anpe" + ("tu" if udp else "t")]
            if not v6:
                args.append("-4")
            out, note = run_tool(args)
            if note:
                notes.append(note)
            if out is None:
                continue
            flows = parse_ss_text(out, "ss")
        elif src == "netstat":
            args = ["netstat", "-anp" + ("tu" if udp else "t")]
            out, note = run_tool(args)
            if note:
                notes.append(note)
            if out is None:
                continue
            flows = parse_netstat_text(out, "netstat")
        if not v6:
            flows = [f for f in flows if f.family == 4]
        if not udp:
            flows = [f for f in flows if not f.proto.startswith("udp")]
        flows = _dedupe(flows)
        snap = Snapshot(flows, src, notes)
        if resolve:
            snap.proc_stats = attach_processes(flows)
            enrich_from_pid(flows)
            if snap.proc_stats.get("denied"):
                snap.notes.append(f"{snap.proc_stats['denied']} processes not inspectable "
                                  "(run as root for full process mapping)")
        else:
            for f in flows:
                if f.uid >= 0:
                    f.user = uid_name(f.uid)
        if flows or src == order.get(source, order["auto"])[-1]:
            return snap
        notes.append(f"{src}: no rows")
    return Snapshot([], "none", notes + ["no flow source available"])

def load_dump_file(path: Path, fmt: str = "auto") -> Snapshot:
    text = read_text_file(path) if sys.stdout.isatty() else _quiet_read(path)
    if text is None:
        return Snapshot([], "file", [f"could not read {path}"])
    # A saved OFlow JSON snapshot is accepted too
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            d = json.loads(text)
            if isinstance(d, dict) and "flows" in d:
                s = Snapshot.from_dict(d)
                s.notes.append(f"loaded OFlow JSON snapshot {path.name}")
                return s
        except json.JSONDecodeError:
            pass
    flows, used = parse_dump(text, fmt, f"file:{path.name}")
    notes = [f"format detected: {used}"]
    if used == "tcpdump":
        notes.append("this looks like tcpdump text — use the PCAP-lite module (--pcap)")
    snap = Snapshot(_dedupe(flows), f"file:{used}", notes)
    for f in snap.flows:
        if f.uid >= 0:
            f.user = uid_name(f.uid)
    return snap

def _quiet_read(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"[ERROR] cannot read {path}: {e}", file=sys.stderr)
        return None
