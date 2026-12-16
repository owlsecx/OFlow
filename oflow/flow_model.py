from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# FLOW DATA MODEL
# ═══════════════════════════════════════════════════════════════


# Kernel TCP state codes (include/net/tcp_states.h)
_TCP_STATES: Dict[str, str] = {
    "01": "ESTABLISHED", "02": "SYN_SENT",  "03": "SYN_RECV",
    "04": "FIN_WAIT1",   "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE",       "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN",      "0B": "CLOSING",   "0C": "NEW_SYN_RECV",
}

# Normalise the spellings used by ss / netstat / proc into one vocabulary
_STATE_ALIASES: Dict[str, str] = {
    "ESTAB": "ESTABLISHED", "ESTABLISHED": "ESTABLISHED",
    "SYN-SENT": "SYN_SENT", "SYN_SENT": "SYN_SENT",
    "SYN-RECV": "SYN_RECV", "SYN_RECV": "SYN_RECV",
    "FIN-WAIT-1": "FIN_WAIT1", "FIN_WAIT1": "FIN_WAIT1",
    "FIN-WAIT-2": "FIN_WAIT2", "FIN_WAIT2": "FIN_WAIT2",
    "TIME-WAIT": "TIME_WAIT", "TIME_WAIT": "TIME_WAIT",
    "CLOSE-WAIT": "CLOSE_WAIT", "CLOSE_WAIT": "CLOSE_WAIT",
    "LAST-ACK": "LAST_ACK", "LAST_ACK": "LAST_ACK",
    "LISTEN": "LISTEN", "CLOSING": "CLOSING", "CLOSE": "CLOSE",
    "CLOSED": "CLOSE", "UNCONN": "UNCONN", "UNCONNECTED": "UNCONN",
    "NEW_SYN_RECV": "NEW_SYN_RECV",
}

_LISTEN_STATES = {"LISTEN", "UNCONN"}

def norm_state(s: str) -> str:
    s = (s or "").strip().upper()
    return _STATE_ALIASES.get(s, s or "UNKNOWN")

class Flow:
    """One socket / session record, regardless of where it was parsed from."""

    __slots__ = ("proto", "family", "laddr", "lport", "raddr", "rport", "state",
                 "inode", "uid", "pid", "process", "cmdline", "user", "source",
                 "recvq", "sendq", "timer", "age", "tags")

    def __init__(self, proto: str, laddr: str, lport: int, raddr: str, rport: int,
                 state: str, source: str = "?") -> None:
        self.proto   = proto.lower()
        self.family  = 6 if ":" in laddr or ":" in raddr else 4
        self.laddr   = laddr
        self.lport   = int(lport)
        self.raddr   = raddr
        self.rport   = int(rport)
        self.state   = norm_state(state)
        self.inode   = 0
        self.uid     = -1
        self.pid     = 0
        self.process = ""
        self.cmdline = ""
        self.user    = ""
        self.source  = source
        self.recvq   = 0
        self.sendq   = 0
        self.timer   = ""
        self.age: Optional[float] = None
        self.tags: List[str] = []

    # ── convenience ──────────────────────────────────────────
    @property
    def is_listener(self) -> bool:
        if self.state in _LISTEN_STATES:
            return True
        return self.proto.startswith("udp") and self.raddr in ("0.0.0.0", "::", "*") \
            and self.rport == 0

    @property
    def is_established(self) -> bool:
        return self.state == "ESTABLISHED"

    @property
    def local(self) -> str:
        return fmt_endpoint(self.laddr, self.lport)

    @property
    def remote(self) -> str:
        if self.is_listener and self.rport == 0:
            return "*"
        return fmt_endpoint(self.raddr, self.rport)

    @property
    def proc_label(self) -> str:
        if self.process and self.pid:
            return f"{self.process}/{self.pid}"
        if self.process:
            return self.process
        if self.pid:
            return str(self.pid)
        return "-"

    def key(self) -> str:
        """Stable identity used for baseline/diff (ignores ephemeral local port
        on outbound connections so a new TCP handshake isn't 'new')."""
        if self.is_listener:
            return f"L|{self.proto}|{self.laddr}|{self.lport}"
        return f"C|{self.proto}|{self.raddr}|{self.rport}|{self.process or '-'}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proto": self.proto, "family": self.family,
            "local_addr": self.laddr, "local_port": self.lport,
            "remote_addr": self.raddr, "remote_port": self.rport,
            "state": self.state, "inode": self.inode, "uid": self.uid,
            "user": self.user, "pid": self.pid, "process": self.process,
            "cmdline": self.cmdline, "recv_q": self.recvq, "send_q": self.sendq,
            "age_seconds": None if self.age is None else round(self.age, 1),
            "source": self.source, "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Flow":
        f = cls(str(d.get("proto", "tcp")), str(d.get("local_addr", "0.0.0.0")),
                int(d.get("local_port", 0) or 0), str(d.get("remote_addr", "0.0.0.0")),
                int(d.get("remote_port", 0) or 0), str(d.get("state", "")),
                str(d.get("source", "baseline")))
        f.inode   = int(d.get("inode", 0) or 0)
        f.uid     = int(d.get("uid", -1) if d.get("uid") is not None else -1)
        f.user    = str(d.get("user", "") or "")
        f.pid     = int(d.get("pid", 0) or 0)
        f.process = str(d.get("process", "") or "")
        f.cmdline = str(d.get("cmdline", "") or "")
        f.recvq   = int(d.get("recv_q", 0) or 0)
        f.sendq   = int(d.get("send_q", 0) or 0)
        age = d.get("age_seconds")
        f.age = float(age) if isinstance(age, (int, float)) else None
        f.tags = [str(t) for t in d.get("tags", []) if t]
        return f

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"<Flow {self.proto} {self.local} -> {self.remote} {self.state} {self.proc_label}>"

def fmt_endpoint(addr: str, port: int) -> str:
    if ":" in addr:
        return f"[{addr}]:{port}"
    return f"{addr}:{port}"

def split_endpoint(ep: str) -> Tuple[str, int]:
    """Split 'addr:port', '[v6]:port', 'v6.port' (BSD) or '*:*' into parts."""
    ep = ep.strip()
    if not ep:
        return "0.0.0.0", 0
    m = re.match(r"^\[(.+?)\](?::|\.)(\*|\d+)$", ep)
    if m:
        addr, port = m.group(1), m.group(2)
    elif ep.count(":") >= 1:
        addr, _, port = ep.rpartition(":")
    elif ep.count(".") == 4:  # BSD style 1.2.3.4.80
        addr, _, port = ep.rpartition(".")
    else:
        addr, port = ep, "0"
    addr = addr.split("%", 1)[0]  # strip scope id (fe80::1%eth0)
    if addr in ("*", ""):
        addr = "::" if ep.startswith("[") or ep.count(":") > 1 else "0.0.0.0"
    if addr.startswith("::ffff:") and "." in addr:
        addr = addr[7:]
    try:
        p = 0 if port in ("*", "") else int(port)
    except ValueError:
        p = 0
    return addr, p
