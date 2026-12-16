from __future__ import annotations

from typing import List, Optional

from .anomaly import Finding, sev_color, severity_summary
from .collectors import Snapshot
from .colour_design_system import C, color
from .config import CONFIG
from .filter_sort import flow_stats
from .flow_model import Flow
from .geo_asn import class_color, classify_ip, service_name, state_color
from .ui_primitives import fmt_duration, hint, info, kv, mini_bar, ok, section, shorten, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def render_flow_table(flows: List[Flow], limit: Optional[int] = None,
                      show_class: bool = True) -> None:
    limit = limit if limit is not None else int(CONFIG.get("table_limit", 60))
    if not flows:
        warn("No flows match.")
        return
    rows = []
    for f in flows[: limit if limit > 0 else None]:
        rcls = "" if f.is_listener else classify_ip(f.raddr)[0]
        svc = service_name(f.lport if f.is_listener else f.rport, f.proto)
        row = [
            f.proto + ("6" if f.family == 6 else ""),
            color(f.state, state_color(f.state)),
            shorten(f.local, 30),
            shorten(f.remote, 30),
            shorten(svc or "-", 12),
        ]
        if show_class:
            row.append(color(rcls or "-", class_color(rcls)))
        row += [shorten(f.proc_label, 22), fmt_duration(f.age)]
        rows.append(row)
    hdr = ["Proto", "State", "Local", "Remote", "Service"]
    if show_class:
        hdr.append("Class")
    hdr += ["Process/PID", "Age"]
    table(hdr, rows, [C.DIM, C.WHITE, C.WHITE, C.WHITE, C.CYAN, C.WHITE, C.MAGENTA, C.DIM])
    if limit > 0 and len(flows) > limit:
        info(f"{len(flows) - limit} more rows not shown (table_limit={limit}; export for all).")

def render_stats(snap: Snapshot, flows: Optional[List[Flow]] = None) -> None:
    flows = snap.flows if flows is None else flows
    s = flow_stats(flows)
    section("Snapshot")
    kv("Source", snap.source)
    kv("Taken", snap.taken)
    kv("Host", snap.host)
    kv("Flows", s["total"], clr=C.CYAN)
    kv("Listening sockets", s["listeners"], clr=C.CYAN)
    kv("Established", s["established"], clr=C.GREEN)
    kv("Unique remotes", s["unique_remotes"])
    kv("Mapped to process", f"{s['with_process']}/{s['total']}")
    if snap.notes:
        for n in snap.notes:
            hint(n)
    if s["states"]:
        section("States")
        mx = s["states"][0][1]
        for st, n in s["states"]:
            print(f"  {color(f'{st:<13}', state_color(st))} {mini_bar(n, mx)} {n}")

def render_findings(findings: List[Finding], verbose: bool = True) -> None:
    if not findings:
        ok("No anomalies detected by current heuristics.")
        return
    summ = severity_summary(findings)
    print("  " + "  ".join(color(f"{k.upper()}:{v}", sev_color(k)) for k, v in summ.items() if v))
    print()
    for i, fd in enumerate(findings, 1):
        tag = color(f"[{fd.severity.upper():<8}]", sev_color(fd.severity))
        print(f"  {tag} {color(fd.title, C.WHITE)}")
        if verbose:
            print(color(f"             rule: {fd.rule}", C.DIM))
            if fd.detail:
                for chunk in _wrap(fd.detail, 62):
                    print(color(f"             {chunk}", C.DIM))
            for f in fd.flows[:3]:
                print(color(f"             • {f.proto} {f.local} → {f.remote} {f.proc_label}", C.DIM))
            if len(fd.flows) > 3:
                print(color(f"             • … {len(fd.flows) - 3} more", C.DIM))

def _wrap(text: str, width: int) -> List[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines
