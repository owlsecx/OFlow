from __future__ import annotations

from typing import List, Optional, Tuple
import re

from .flow_model import Flow, _STATE_ALIASES, norm_state, split_endpoint
from .procnet_parser import parse_proc_net_text

# ═══════════════════════════════════════════════════════════════
# ss / netstat PARSERS
# ═══════════════════════════════════════════════════════════════


_SS_USERS_RE = re.compile(r'\("([^"]*)",pid=(\d+),fd=(\d+)\)')
_SS_INO_RE   = re.compile(r"\bino:(\d+)")
_SS_UID_RE   = re.compile(r"\buid:(\d+)")

def _ss_line_to_flow(parts: List[str], has_netid: bool, default_proto: str,
                     source: str) -> Optional[Flow]:
    idx = 0
    proto = default_proto
    if has_netid:
        proto = parts[0].lower()
        idx = 1
    if proto not in ("tcp", "udp", "tcp6", "udp6", "raw", "sctp", "dccp"):
        return None
    try:
        state = parts[idx]
        recvq = int(parts[idx + 1])
        sendq = int(parts[idx + 2])
        laddr, lport = split_endpoint(parts[idx + 3])
        raddr, rport = split_endpoint(parts[idx + 4])
    except (IndexError, ValueError):
        return None
    f = Flow(proto.rstrip("6"), laddr, lport, raddr, rport, state, source)
    f.recvq, f.sendq = recvq, sendq
    rest = " ".join(parts[idx + 5:])
    m = _SS_USERS_RE.search(rest)
    if m:
        f.process = m.group(1)
        f.pid = int(m.group(2))
    m = _SS_INO_RE.search(rest)
    if m:
        f.inode = int(m.group(1))
    m = _SS_UID_RE.search(rest)
    if m:
        f.uid = int(m.group(1))
    return f

def parse_ss_text(text: str, source: str = "ss") -> List[Flow]:
    flows: List[Flow] = []
    has_netid = True
    default_proto = "tcp"
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith("netid"):
            has_netid = True
            continue
        if low.startswith("state") and "recv-q" in low:
            has_netid = False
            continue
        parts = s.split()
        # ss wraps the process column onto its own line on narrow terminals
        if parts[0].startswith("users:") and flows:
            m = _SS_USERS_RE.search(s)
            if m and not flows[-1].pid:
                flows[-1].process, flows[-1].pid = m.group(1), int(m.group(2))
            continue
        f = _ss_line_to_flow(parts, has_netid, default_proto, source)
        if f is None and has_netid and parts and norm_state(parts[0]) in _STATE_ALIASES.values():
            f = _ss_line_to_flow(parts, False, default_proto, source)
        if f:
            flows.append(f)
    return flows

def parse_netstat_text(text: str, source: str = "netstat") -> List[Flow]:
    flows: List[Flow] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "tcp6", "udp", "udp6", "tcp4", "udp4", "udpl", "raw", "raw6"):
            continue
        proto = proto.rstrip("46").replace("udpl", "udp")
        try:
            recvq, sendq = int(parts[1]), int(parts[2])
        except ValueError:
            continue
        laddr, lport = split_endpoint(parts[3])
        raddr, rport = split_endpoint(parts[4])
        state = ""
        pidprog = ""
        tail = parts[5:]
        if tail:
            if norm_state(tail[0]) in _STATE_ALIASES.values() and "/" not in tail[0]:
                state = tail[0]
                tail = tail[1:]
            if tail:
                pidprog = " ".join(tail)
        if not state:
            if proto.startswith("udp"):
                state = "UNCONN" if rport == 0 else "ESTABLISHED"
            else:
                state = "UNKNOWN"
        f = Flow(proto, laddr, lport, raddr, rport, state, source)
        f.recvq, f.sendq = recvq, sendq
        m = re.match(r"^(\d+)/(.+)$", pidprog.strip())
        if m:
            f.pid = int(m.group(1))
            f.process = m.group(2).split(":")[0].strip()
        flows.append(f)
    return flows

def detect_dump_format(text: str) -> str:
    """Guess whether a text dump came from ss, netstat, /proc/net or tcpdump."""
    head = "\n".join(text.splitlines()[:15]).lower()
    if re.search(r"^\s*sl\s+local_address\s+rem_address", head, re.M):
        return "proc"
    if re.search(r"^\s*\d+:\s+[0-9a-f]{8,32}:[0-9a-f]{4}\s", head, re.M):
        return "proc"
    if "netid" in head or ("state" in head and "recv-q" in head and "peer" in head):
        return "ss"
    if "proto" in head and "foreign address" in head:
        return "netstat"
    if "users:((" in head or re.search(r"^\s*(tcp|udp)\s+(estab|listen|unconn)", head, re.M):
        return "ss"
    if re.search(r"^\s*(tcp6?|udp6?)\s+\d+\s+\d+\s+\S+\s+\S+", head, re.M):
        return "netstat"
    if re.search(r"\d\d:\d\d:\d\d\.\d+\s+(ip6?|arp)\s", head, re.M) or \
            re.search(r"^\s*\d+\.\d+\s+ip6?\s", head, re.M):
        return "tcpdump"
    return "unknown"

def parse_dump(text: str, fmt: str = "auto", source: str = "file") -> Tuple[List[Flow], str]:
    if fmt == "auto":
        fmt = detect_dump_format(text)
    if fmt == "proc":
        # a dump may contain several tables concatenated; detect v6 by addr length
        flows: List[Flow] = []
        proto = "tcp"
        for block in re.split(r"(?m)^(?=\s*sl\s+local_address)|^#+\s*(tcp6?|udp6?)\s*$", text):
            if not block:
                continue
            if block.strip() in ("tcp", "tcp6", "udp", "udp6"):
                proto = block.strip()
                continue
            flows.extend(parse_proc_net_text(block, proto, source))
        return flows, "proc"
    if fmt == "ss":
        return parse_ss_text(text, source), "ss"
    if fmt == "netstat":
        return parse_netstat_text(text, source), "netstat"
    if fmt == "tcpdump":
        return [], "tcpdump"
    # last resort: try every parser and keep the one that yields most rows
    best: Tuple[List[Flow], str] = ([], "unknown")
    for name, fn in (("ss", parse_ss_text), ("netstat", parse_netstat_text)):
        try:
            got = fn(text, source)
        except Exception:  # noqa: BLE001
            got = []
        if len(got) > len(best[0]):
            best = (got, name)
    return best
