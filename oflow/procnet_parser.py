from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import socket
import struct

from .config import CONFIG
from .flow_model import Flow, _TCP_STATES

# ═══════════════════════════════════════════════════════════════
# /proc/net PARSER
# ═══════════════════════════════════════════════════════════════


_PROC_TABLES = [("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"),
                ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")]

def _hex_to_ipv4(h: str) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(h, 16)))

def _hex_to_ipv6(h: str) -> str:
    # four little-endian 32-bit words
    raw = b"".join(struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 32, 8))
    addr = socket.inet_ntop(socket.AF_INET6, raw)
    if addr.startswith("::ffff:") and "." in addr:
        return addr[7:]
    return addr

def _decode_proc_endpoint(ep: str) -> Tuple[str, int]:
    h, _, p = ep.partition(":")
    port = int(p, 16) if p else 0
    if len(h) == 8:
        return _hex_to_ipv4(h), port
    if len(h) == 32:
        return _hex_to_ipv6(h), port
    raise ValueError(f"bad address field {ep!r}")

def parse_proc_net_text(text: str, proto: str, source: str = "proc") -> List[Flow]:
    """Parse the content of one /proc/net/{tcp,udp}[6] table."""
    flows: List[Flow] = []
    for ln, line in enumerate(text.splitlines()):
        parts = line.split()
        if ln == 0 and parts and parts[0] == "sl":
            continue
        if len(parts) < 10 or not parts[0].endswith(":"):
            continue
        try:
            laddr, lport = _decode_proc_endpoint(parts[1])
            raddr, rport = _decode_proc_endpoint(parts[2])
            st_code = parts[3].upper()
            if proto.startswith("tcp"):
                state = _TCP_STATES.get(st_code, f"0x{st_code}")
            else:
                state = "ESTABLISHED" if st_code == "01" else "UNCONN"
            f = Flow(proto.rstrip("6") if CONFIG.get("merge_v6_proto", True) else proto,
                     laddr, lport, raddr, rport, state, source)
            if ":" in laddr:
                f.family = 6
            tx, _, rx = parts[4].partition(":")
            f.sendq = int(tx, 16)
            f.recvq = int(rx, 16)
            f.timer = parts[5]
            f.uid   = int(parts[7])
            f.inode = int(parts[9])
            flows.append(f)
        except (ValueError, IndexError, OSError):
            continue
    return flows

def read_proc_net(include_v6: bool = True, include_udp: bool = True,
                  root: str = "/proc") -> Tuple[List[Flow], List[str]]:
    flows: List[Flow] = []
    notes: List[str] = []
    for proto, path in _PROC_TABLES:
        if proto.endswith("6") and not include_v6:
            continue
        if proto.startswith("udp") and not include_udp:
            continue
        p = Path(root) / Path(path).relative_to("/proc")
        try:
            text = p.read_text(encoding="ascii", errors="replace")
        except FileNotFoundError:
            notes.append(f"{p} not present")
            continue
        except PermissionError:
            notes.append(f"{p} permission denied")
            continue
        except OSError as e:
            notes.append(f"{p}: {e}")
            continue
        flows.extend(parse_proc_net_text(text, proto, "proc"))
    return flows, notes
