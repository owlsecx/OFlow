from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple
import os
import re
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .colour_design_system import C
from .config import CONFIG
from .flow_model import Flow
from .geo_asn import ENRICH, _BIND_TOOLS, _INTERPRETERS, _SERVICES, _SHELL_NAMES, _SUSPICIOUS_PORTS, classify_ip, service_name
from .ui_primitives import fmt_duration, shorten

if _TYPE_CHECKING:
    from .collectors import Snapshot

# ═══════════════════════════════════════════════════════════════
# ANOMALY HEURISTICS
# ═══════════════════════════════════════════════════════════════


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

def sev_color(sev: str) -> str:
    return {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
            "low": C.YELLOW, "info": C.DIM}.get(sev, C.WHITE)

class Finding:
    __slots__ = ("severity", "rule", "title", "detail", "flows")

    def __init__(self, severity: str, rule: str, title: str, detail: str = "",
                 flows: Optional[List[Flow]] = None) -> None:
        self.severity = severity
        self.rule = rule
        self.title = title
        self.detail = detail
        self.flows = flows or []

    def to_dict(self) -> Dict[str, Any]:
        return {"severity": self.severity, "rule": self.rule, "title": self.title,
                "detail": self.detail,
                "flows": [f"{f.proto} {f.local} -> {f.remote} {f.state} {f.proc_label}"
                          for f in self.flows[:25]]}

def _base_name(proc: str, cmdline: str) -> str:
    """Best-effort executable name: handles 'python3.11', '/usr/bin/bash -i'."""
    name = (proc or "").strip()
    if not name and cmdline:
        name = os.path.basename(cmdline.split()[0])
    name = name.lower()
    m = re.match(r"^([a-z]+?)(\d+(\.\d+)*)?$", name)
    if m and m.group(1) in {"python", "perl", "ruby", "php", "lua", "node"}:
        return m.group(1)
    return name

def _cmd_markers(cmdline: str) -> List[str]:
    """Spot classic reverse-shell idioms inside a command line."""
    c = cmdline.lower()
    marks = []
    patterns = [
        (r"/dev/tcp/", "bash /dev/tcp redirection"),
        (r"/dev/udp/", "bash /dev/udp redirection"),
        (r"\bnc(at)?\b.*\s-e\s", "netcat -e exec"),
        (r"\bnc(at)?\b.*\s-c\s", "netcat -c exec"),
        (r"socat\b.*exec:", "socat EXEC:"),
        (r"socket\.socket.*connect", "python socket connect"),
        (r"pty\.spawn", "pty.spawn"),
        (r"subprocess\.call\(\[?['\"]/bin/(ba)?sh", "subprocess /bin/sh"),
        (r"os\.dup2", "os.dup2 fd hijack"),
        (r"\bsh\s+-i\b|\bbash\s+-i\b", "interactive shell -i"),
        (r"mkfifo|mknod\s+\S+\s+p", "named pipe"),
        (r"openssl\s+s_client", "openssl s_client tunnel"),
        (r"fsockopen", "php fsockopen"),
        (r"tcpsocket\.(new|open)", "ruby TCPSocket"),
        (r"io::socket::inet", "perl IO::Socket"),
        (r"base64\s+-d|frombase64string", "base64-decoded payload"),
    ]
    for pat, label in patterns:
        if re.search(pat, c):
            marks.append(label)
    return marks

def detect_anomalies(flows: List[Flow], baseline: Optional["Snapshot"] = None,
                     cfg: Optional[Dict[str, Any]] = None) -> List[Finding]:
    cfg = cfg or CONFIG
    findings: List[Finding] = []
    fanout_t   = int(cfg.get("fanout_threshold", 15))
    fanin_t    = int(cfg.get("fanin_threshold", 25))
    high_floor = int(cfg.get("high_port_floor", 20000))
    long_secs  = int(cfg.get("long_lived_seconds", 3600))
    syn_t      = int(cfg.get("synrecv_threshold", 30))
    trusted_ports = set(int(p) for p in cfg.get("trusted_listen_ports", []) if str(p).isdigit()
                        or isinstance(p, int))
    trusted_procs = set(str(p).lower() for p in cfg.get("trusted_processes", []))

    conns = [f for f in flows if not f.is_listener and f.raddr not in ("0.0.0.0", "::")]
    listeners = [f for f in flows if f.is_listener]
    est = [f for f in conns if f.is_established]

    # ── 1. Reverse-shell heuristics ──────────────────────────
    for f in est:
        name = _base_name(f.process, f.cmdline)
        if not name:
            continue
        marks = _cmd_markers(f.cmdline) if f.cmdline else []
        is_shell = name in _SHELL_NAMES
        is_interp = name in _INTERPRETERS
        uncommon = f.rport not in _SERVICES or f.rport in _SUSPICIOUS_PORTS
        outbound = f.lport >= 1024 and f.lport > f.rport or f.rport in _SUSPICIOUS_PORTS
        if is_shell and (outbound or marks):
            findings.append(Finding(
                "critical", "revshell.shell",
                f"Shell '{name}' (pid {f.pid}) holds an outbound socket to {f.remote}",
                "Interactive shells normally never own network sockets directly. "
                + (("Markers: " + ", ".join(marks)) if marks else
                   "Classic sign of a bash/sh reverse shell."), [f]))
        elif is_interp and uncommon and outbound and classify_ip(f.raddr)[0] != "loopback":
            sev = "high" if (marks or f.rport in _SUSPICIOUS_PORTS) else "medium"
            findings.append(Finding(
                sev, "revshell.interp",
                f"{name} (pid {f.pid}) connected to {f.remote} on uncommon port {f.rport}",
                ("Markers: " + ", ".join(marks)) if marks else
                "Interpreter with a raw outbound socket to a non-standard port.", [f]))
        elif marks:
            findings.append(Finding(
                "high", "revshell.cmdline",
                f"Reverse-shell idiom in cmdline of {f.proc_label} → {f.remote}",
                ", ".join(marks) + f" — {shorten(f.cmdline, 90)}", [f]))

    # ── 2. Suspicious remote ports ───────────────────────────
    for f in est:
        if f.rport in _SUSPICIOUS_PORTS and f.lport > f.rport and \
                not any(f in x.flows for x in findings):
            findings.append(Finding(
                "medium", "port.suspicious",
                f"Outbound to C2/backdoor-typical port {f.rport} ({f.remote})",
                f"Owner: {f.proc_label}. Ports like {f.rport} are popular defaults "
                "for netcat / Metasploit / ad-hoc listeners.", [f]))

    # ── 3. Fan-out: many connections to one remote ───────────
    per_remote: Dict[str, List[Flow]] = defaultdict(list)
    local_listen = {(l.proto, l.lport) for l in listeners}
    for f in conns:
        if (f.proto, f.lport) in local_listen:
            continue  # inbound to our own service — handled by fan-in rule
        per_remote[f.raddr].append(f)
    for raddr, fl in per_remote.items():
        if len(fl) >= fanout_t and classify_ip(raddr)[0] != "loopback":
            ports = Counter(x.rport for x in fl)
            procs = Counter(x.process or "-" for x in fl)
            findings.append(Finding(
                "medium" if len(fl) < fanout_t * 3 else "high", "fanout.remote",
                f"{len(fl)} connections to single remote {raddr}",
                f"ports {dict(ports.most_common(5))}, owners {dict(procs.most_common(3))}. "
                "Could be beaconing, scraping, brute-force or a connection leak.", fl))

    # ── 4. Fan-in: many peers hitting one local port ─────────
    per_lport: Dict[Tuple[str, int], List[Flow]] = defaultdict(list)
    listen_ports = local_listen
    for f in conns:
        if (f.proto, f.lport) in listen_ports:
            per_lport[(f.proto, f.lport)].append(f)
    for (proto, lport), fl in per_lport.items():
        peers = {x.raddr for x in fl}
        if len(fl) >= fanin_t:
            findings.append(Finding(
                "low" if len(peers) > 5 else "medium", "fanin.port",
                f"{len(fl)} inbound sessions on {proto}/{lport} from {len(peers)} peer(s)",
                "High concurrency on one service. Few peers + many sessions may "
                "indicate brute-force or flooding.", fl))

    # ── 5. Half-open / SYN backlog ───────────────────────────
    syn = [f for f in flows if f.state in ("SYN_RECV", "NEW_SYN_RECV")]
    if len(syn) >= syn_t:
        findings.append(Finding(
            "high", "synflood", f"{len(syn)} half-open (SYN_RECV) sessions",
            "Possible SYN flood or scan against local services.", syn))
    synsent = [f for f in flows if f.state == "SYN_SENT"]
    if len(synsent) >= max(10, syn_t // 2):
        targets = {f.raddr for f in synsent}
        findings.append(Finding(
            "medium", "synsent.burst",
            f"{len(synsent)} outbound SYN_SENT to {len(targets)} host(s)",
            "Many unanswered outbound connection attempts — a local scanner, worm "
            "or blocked egress.", synsent))

    # ── 6. Listeners on rare high ports / wildcard ───────────
    for f in listeners:
        name = _base_name(f.process, f.cmdline)
        if f.lport in trusted_ports or name in trusted_procs:
            continue
        lcls = classify_ip(f.laddr)[0]
        exposed = lcls in ("unspecified", "public", "private")
        if f.lport >= high_floor and f.lport not in _SERVICES and exposed:
            sev = "high" if f.lport in _SUSPICIOUS_PORTS or name in _SHELL_NAMES | _INTERPRETERS \
                else "medium"
            findings.append(Finding(
                sev, "listen.highport",
                f"{f.proto.upper()} listener on rare high port {f.lport} ({f.local})",
                f"Owner {f.proc_label}. Unregistered high ports bound on all/external "
                "interfaces are typical for bind shells and dev servers.", [f]))
        elif f.lport in _SUSPICIOUS_PORTS and exposed:
            findings.append(Finding(
                "high", "listen.suspicious",
                f"Listener on backdoor-typical port {f.lport} ({f.local})",
                f"Owner {f.proc_label}.", [f]))
        if name in _SHELL_NAMES | _INTERPRETERS and exposed and \
                not any(f in x.flows for x in findings):
            # app runtimes (node/python/ruby …) routinely serve; shells and
            # relay tools (nc/socat) almost never do
            raw_tool = name in _SHELL_NAMES or name in _BIND_TOOLS
            findings.append(Finding(
                "high" if raw_tool else "low", "listen.interp",
                f"{name} is listening on {f.local}",
                "Interpreter / shell acting as server — check for bind shell or "
                "forgotten `python -m http.server`.", [f]))

    # ── 7. Long-lived odd sessions ───────────────────────────
    for f in est:
        if f.age is None or f.age < long_secs:
            continue
        cls = classify_ip(f.raddr)[0]
        if cls not in ("public", "bogon"):
            continue
        if f.rport in (443, 80, 22, 993, 995, 5222, 5223, 853) and f.rport in _SERVICES:
            continue
        findings.append(Finding(
            "low" if f.rport in _SERVICES else "medium", "session.longlived",
            f"Long-lived session ({fmt_duration(f.age)}) to {f.remote}",
            f"Owner {f.proc_label}; uncommon port {f.rport} "
            f"({service_name(f.rport, f.proto) or 'unknown service'}).", [f]))

    # ── 8. Bogon remotes ─────────────────────────────────────
    for f in conns:
        cls, note = classify_ip(f.raddr)
        if cls == "bogon":
            findings.append(Finding(
                "medium", "remote.bogon",
                f"Session with bogon address {f.raddr} ({note})",
                "Bogon / documentation / reserved space should never appear on "
                "real links — spoofing, misconfiguration or tunnelling.", [f]))

    # ── 9. Enrichment risk tags ──────────────────────────────
    if ENRICH.loaded:
        for f in conns:
            meta = ENRICH.lookup(f.raddr)
            risk = meta.get("risk", "").lower()
            if risk in ("high", "critical", "malicious", "bad"):
                findings.append(Finding(
                    "critical" if risk in ("critical", "malicious") else "high",
                    "enrich.risk",
                    f"Remote {f.raddr} tagged '{meta.get('label', risk)}' in enrichment file",
                    f"Owner {f.proc_label}, port {f.rport}.", [f]))

    # ── 10. CLOSE_WAIT leak ──────────────────────────────────
    cw = Counter(f.proc_label for f in flows if f.state == "CLOSE_WAIT")
    for proc, n in cw.items():
        if n >= 10:
            findings.append(Finding(
                "low", "closewait.leak", f"{n} CLOSE_WAIT sockets held by {proc}",
                "Application is not closing sockets — resource leak (not "
                "necessarily malicious).",
                [f for f in flows if f.state == "CLOSE_WAIT" and f.proc_label == proc]))

    # ── 11. Spike vs baseline ────────────────────────────────
    if baseline is not None:
        findings.extend(spike_findings(flows, baseline.flows, cfg))

    findings.sort(key=lambda x: (-_SEV_ORDER.get(x.severity, 0), x.rule))
    return findings

def spike_findings(cur: List[Flow], base: List[Flow],
                   cfg: Optional[Dict[str, Any]] = None) -> List[Finding]:
    cfg = cfg or CONFIG
    factor = float(cfg.get("spike_factor", 2.0))
    min_d = int(cfg.get("spike_min_delta", 20))
    out: List[Finding] = []

    def counts(fl: List[Flow]) -> Dict[str, Counter]:
        return {
            "total": Counter({"all": len([f for f in fl if not f.is_listener])}),
            "proc": Counter(f.process or "-" for f in fl if not f.is_listener),
            "remote": Counter(f.raddr for f in fl if not f.is_listener),
            "state": Counter(f.state for f in fl),
        }
    a, b = counts(base), counts(cur)
    for dim in ("total", "proc", "remote", "state"):
        for k, now in b[dim].items():
            was = a[dim].get(k, 0)
            delta = now - was
            if delta >= min_d and now >= factor * max(was, 1):
                out.append(Finding(
                    "medium" if dim != "total" else "high", f"spike.{dim}",
                    f"Spike in {dim} '{k}': {was} → {now} (+{delta})",
                    f"Exceeds {factor:g}× baseline and +{min_d} minimum delta."))
    return out

def severity_summary(findings: List[Finding]) -> Dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in ("critical", "high", "medium", "low", "info")}
