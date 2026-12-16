from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Tuple
import ipaddress

from .flow_model import Flow, norm_state
from .geo_asn import classify_ip, service_name

# ═══════════════════════════════════════════════════════════════
# FILTER / SORT
# ═══════════════════════════════════════════════════════════════


_SORT_KEYS = {
    "state":   lambda f: (f.state, f.proto, f.lport),
    "lport":   lambda f: (f.lport, f.proto),
    "rport":   lambda f: (f.rport, f.raddr),
    "remote":  lambda f: (_ip_sort_key(f.raddr), f.rport),
    "local":   lambda f: (_ip_sort_key(f.laddr), f.lport),
    "process": lambda f: ((f.process or "~").lower(), f.pid, f.lport),
    "proto":   lambda f: (f.proto, f.lport),
    "age":     lambda f: (-(f.age or 0.0),),
    "queue":   lambda f: (-(f.recvq + f.sendq),),
}

def _ip_sort_key(a: str) -> Tuple[int, int]:
    try:
        ip = ipaddress.ip_address(a)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)

def parse_filter_expr(expr: str) -> Dict[str, List[str]]:
    """'state=listen port=22,443 proc=ssh remote=10.0.0.0/8 class=public'"""
    out: Dict[str, List[str]] = defaultdict(list)
    for tok in expr.split():
        if "=" in tok:
            k, _, v = tok.partition("=")
            out[k.strip().lower()].extend(x for x in v.split(",") if x)
        elif tok.lower() in ("listen", "listening"):
            out["view"].append("listen")
        elif tok.lower() in ("estab", "established"):
            out["view"].append("established")
        else:
            out["text"].append(tok)
    return dict(out)

def _match_addr(addr: str, pats: List[str]) -> bool:
    for p in pats:
        if "/" in p:
            try:
                if ipaddress.ip_address(addr) in ipaddress.ip_network(p, strict=False):
                    return True
            except ValueError:
                continue
        elif p.endswith("*") and addr.startswith(p[:-1]):
            return True
        elif addr == p:
            return True
    return False

def _match_ports(port: int, pats: List[str]) -> bool:
    for p in pats:
        if "-" in p:
            a, _, b = p.partition("-")
            if a.isdigit() and b.isdigit() and int(a) <= port <= int(b):
                return True
        elif p.isdigit() and int(p) == port:
            return True
        elif not p.isdigit() and service_name(port) == p.lower():
            return True
    return False

def apply_filters(flows: List[Flow], flt: Dict[str, List[str]]) -> List[Flow]:
    res = flows
    if not flt:
        return res
    if "view" in flt:
        v = flt["view"]
        if "listen" in v:
            res = [f for f in res if f.is_listener]
        if "established" in v:
            res = [f for f in res if f.is_established]
    if "state" in flt:
        want = {norm_state(s) if s.lower() not in ("listen", "listening") else "LISTEN"
                for s in flt["state"]}
        if "LISTEN" in want:
            want.add("UNCONN")
        res = [f for f in res if f.state in want]
    if "proto" in flt:
        res = [f for f in res if any(f.proto.startswith(p.lower()) for p in flt["proto"])]
    if "port" in flt:
        res = [f for f in res if _match_ports(f.lport, flt["port"]) or _match_ports(f.rport, flt["port"])]
    if "lport" in flt:
        res = [f for f in res if _match_ports(f.lport, flt["lport"])]
    if "rport" in flt:
        res = [f for f in res if _match_ports(f.rport, flt["rport"])]
    for k in ("proc", "process"):
        if k in flt:
            pats = [p.lower() for p in flt[k]]
            res = [f for f in res if any(p in (f.process or "").lower() or p == str(f.pid)
                                         for p in pats)]
    if "pid" in flt:
        res = [f for f in res if str(f.pid) in flt["pid"]]
    if "user" in flt:
        res = [f for f in res if f.user in flt["user"] or str(f.uid) in flt["user"]]
    if "remote" in flt:
        res = [f for f in res if _match_addr(f.raddr, flt["remote"])]
    if "local" in flt:
        res = [f for f in res if _match_addr(f.laddr, flt["local"])]
    if "class" in flt:
        cls = {c.lower() for c in flt["class"]}
        res = [f for f in res if not f.is_listener and classify_ip(f.raddr)[0] in cls]
    if "family" in flt:
        fam = {int(x.replace("v", "").replace("ipv", "")) for x in flt["family"]
               if x.replace("v", "").replace("ipv", "").isdigit()}
        res = [f for f in res if f.family in fam]
    if "text" in flt:
        for t in flt["text"]:
            tl = t.lower()
            res = [f for f in res if tl in f"{f.local} {f.remote} {f.state} {f.process} "
                                           f"{f.cmdline} {f.user}".lower()]
    return res

def sort_flows(flows: List[Flow], key: str = "state", reverse: bool = False) -> List[Flow]:
    fn = _SORT_KEYS.get(key, _SORT_KEYS["state"])
    try:
        return sorted(flows, key=fn, reverse=reverse)
    except TypeError:
        return list(flows)

def flow_stats(flows: List[Flow]) -> Dict[str, Any]:
    st = Counter(f.state for f in flows)
    pr = Counter(f.proto for f in flows)
    fam = Counter(f"IPv{f.family}" for f in flows)
    remotes = Counter(f.raddr for f in flows if not f.is_listener and f.raddr not in ("0.0.0.0", "::"))
    procs = Counter(f.process or "-" for f in flows)
    return {
        "total": len(flows),
        "listeners": sum(1 for f in flows if f.is_listener),
        "established": st.get("ESTABLISHED", 0),
        "states": st.most_common(), "protocols": pr.most_common(),
        "families": fam.most_common(),
        "unique_remotes": len(remotes),
        "top_remotes": remotes.most_common(10),
        "top_processes": procs.most_common(10),
        "with_process": sum(1 for f in flows if f.pid),
    }
