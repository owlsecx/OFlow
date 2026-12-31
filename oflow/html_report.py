from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

from .anomaly import Finding, severity_summary
from .collectors import Snapshot
from .filter_sort import flow_stats
from .flow_model import Flow
from .geo_asn import classify_ip, service_name
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import __author__, __version__, __website__
from .ui_primitives import fmt_duration

# ═══════════════════════════════════════════════════════════════
# HTML REPORTS
# ═══════════════════════════════════════════════════════════════

_FLOW_HEADS = ["Proto", "State", "Local", "Remote", "Class", "Service", "Process", "User", "Age"]


def _flow_row(f: Flow) -> List[Any]:
    return [f.proto + ("6" if f.family == 6 else ""), f.state, f.local, f.remote,
            "-" if f.is_listener else classify_ip(f.raddr)[0],
            service_name(f.lport if f.is_listener else f.rport, f.proto) or "-", f.proc_label, f.user or "-", fmt_duration(f.age)]


def _findings(findings: List[Finding]) -> str:
    e, out = html.escape, ""
    for x in findings:
        out += (f'<details class="find"><summary>{html_chip(x.severity, x.severity)} {e(x.title)}</summary>'
                + (f"<p>{e(x.detail)}</p>" if x.detail else "") + f"<p>{e(x.rule)}</p>"
                + "".join(f"<p><code>{e(f.local)} → {e(f.remote)} {e(f.state)} {e(f.proc_label)}</code></p>" for f in x.flows[:25])
                + "</details>\n")
    return out


def _page(title: str, meta: List[Any], body: str, note: str = "") -> str:
    return html_page("OFlow", __version__, f"{__author__} · {__website__}", title, meta, body, note)


def flows_to_html(snap: Snapshot, flows: Optional[List[Flow]] = None,
                  findings: Optional[List[Finding]] = None) -> str:
    flows = snap.flows if flows is None else flows
    s = flow_stats(flows)
    tiles = [("Flows", s["total"], ""), ("Listeners", s["listeners"], ""), ("Established", s["established"], ""),
             ("Remote hosts", s["unique_remotes"], "")]
    body = ""
    if findings is not None:
        tiles += [(k.capitalize(), n, "findings") for k, n in severity_summary(findings).items() if n]
        body = ("<h2>Findings</h2>" + _findings(findings)) if findings else "<h2>No anomalies</h2>"
    body = html_tiles(tiles) + body + "<h2>Flows</h2>" + html_search("Filter by address, process, state…") \
        + html_table(_FLOW_HEADS, [_flow_row(f) for f in flows], True)
    return _page("network flows", [("Host", snap.host), ("Source", snap.source), ("Taken", snap.taken)], body, "; ".join(snap.notes))


def diff_to_html(d: Dict[str, Any], clean: bool) -> str:
    body = html_tiles([("Result", "no drift" if clean else "drift", ""), ("New listeners", len(d["new_listeners"]), ""),
                       ("New remote hosts", len(d["new_remotes"]), ""), ("New processes", len(d["new_processes"]), "")])
    for title, key in (("New listeners", "new_listeners"), ("Gone listeners", "gone_listeners"),
                       ("Connections to new hosts", "new_remote_flows"), ("New process and host pairs", "new_pairs")):
        if d[key]:
            body += f"<h2>{title}</h2>" + html_table(_FLOW_HEADS, [_flow_row(f) for f in d[key]])
    for title, key in (("Hosts no longer seen", "gone_remotes"), ("New processes with sockets", "new_processes"),
                       ("Processes gone", "gone_processes")):
        if d[key]:
            body += f"<h2>{title}</h2>" + html_table([title], [[x] for x in d[key]])
    if d["spikes"]:
        body += "<h2>Spikes</h2>" + _findings(d["spikes"])
    return _page("baseline comparison", [("Baseline", f"{d['baseline_taken']} ({d['baseline_count']} flows)"),
                                         ("Now", f"{d['current_taken']} ({d['current_count']} flows)")], body)
