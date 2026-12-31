from __future__ import annotations

from .html_report import flows_to_html
from typing import List, Optional
import csv
import io
import json

from .identity_constants import __edition__, __version__, __website__
from .anomaly import Finding, severity_summary
from .collectors import Snapshot
from .filter_sort import flow_stats
from .flow_model import Flow
from .geo_asn import ENRICH, classify_ip, service_name
from .save_clipboard import offer_clipboard, offer_save
from .ui_primitives import ask, err, file_stamp, fmt_duration, shorten

# ═══════════════════════════════════════════════════════════════
# EXPORT  (TXT / CSV / JSON)
# ═══════════════════════════════════════════════════════════════


_CSV_FIELDS = ["proto", "family", "state", "local_addr", "local_port", "remote_addr",
               "remote_port", "remote_class", "service", "pid", "process", "user",
               "uid", "inode", "recv_q", "send_q", "age_seconds", "cmdline", "source"]

def flows_to_csv(flows: List[Flow]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for f in flows:
        d = f.to_dict()
        d["remote_class"] = "" if f.is_listener else classify_ip(f.raddr)[0]
        d["service"] = service_name(f.lport if f.is_listener else f.rport, f.proto)
        w.writerow(d)
    return buf.getvalue()

def flows_to_json(snap: Snapshot, flows: Optional[List[Flow]] = None,
                  findings: Optional[List[Finding]] = None) -> str:
    d = snap.to_dict()
    if flows is not None:
        d["flows"] = [f.to_dict() for f in flows]
        d["count"] = len(flows)
    for x, f in zip(d["flows"], flows if flows is not None else snap.flows):
        x["remote_class"] = "" if f.is_listener else classify_ip(f.raddr)[0]
        x["service"] = service_name(f.lport if f.is_listener else f.rport, f.proto)
        meta = ENRICH.lookup(f.raddr) if ENRICH.loaded and not f.is_listener else {}
        if meta:
            x["enrichment"] = meta
    d["stats"] = flow_stats(flows if flows is not None else snap.flows)
    if findings is not None:
        d["findings"] = [x.to_dict() for x in findings]
        d["severity"] = severity_summary(findings)
    return json.dumps(d, indent=2, default=str)

def flows_to_txt(snap: Snapshot, flows: Optional[List[Flow]] = None,
                 findings: Optional[List[Finding]] = None) -> str:
    flows = snap.flows if flows is None else flows
    s = flow_stats(flows)
    out = [f"OFlow v{__version__} — {__edition__} — {__website__}",
           f"host={snap.host} source={snap.source} taken={snap.taken}",
           f"flows={s['total']} listeners={s['listeners']} established={s['established']} "
           f"unique_remotes={s['unique_remotes']}", ""]
    fmt = "{:<5} {:<12} {:<44} {:<44} {:<12} {:<24} {}"
    out.append(fmt.format("PROTO", "STATE", "LOCAL", "REMOTE", "CLASS", "PROCESS", "AGE"))
    for f in flows:
        out.append(fmt.format(f.proto + ("6" if f.family == 6 else ""), f.state,
                              f.local, f.remote,
                              "-" if f.is_listener else classify_ip(f.raddr)[0],
                              shorten(f.proc_label, 24), fmt_duration(f.age)))
    if findings:
        out += ["", "FINDINGS"]
        for x in findings:
            out.append(f"[{x.severity.upper()}] {x.title}")
            if x.detail:
                out.append(f"      {x.detail}")
    if snap.notes:
        out += ["", "NOTES"] + [f"  - {n}" for n in snap.notes]
    return "\n".join(out)

def export_payload(fmt: str, snap: Snapshot, flows: Optional[List[Flow]] = None,
                   findings: Optional[List[Finding]] = None) -> str:
    fmt = fmt.lower()
    if fmt == "csv":
        return flows_to_csv(snap.flows if flows is None else flows)
    if fmt == "json":
        return flows_to_json(snap, flows, findings)
    if fmt == "html":
        return flows_to_html(snap, flows, findings)
    return flows_to_txt(snap, flows, findings)

def offer_export(snap: Snapshot, flows: Optional[List[Flow]] = None,
                 findings: Optional[List[Finding]] = None, stem: str = "oflow") -> None:
    print()
    ch = ask("Export format [t]xt / [c]sv / [j]son / [h]tml / Enter to skip").lower()
    if not ch:
        return
    fmt = {"t": "txt", "txt": "txt", "c": "csv", "csv": "csv", "j": "json",
           "json": "json", "h": "html", "html": "html"}.get(ch)
    if not fmt:
        err("Unknown format."); return
    payload = export_payload(fmt, snap, flows, findings)
    offer_save(payload, f"{stem}_{file_stamp()}.{fmt}")
    offer_clipboard(payload)
