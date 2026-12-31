from __future__ import annotations

from .html_report import diff_to_html
from .html_report import flows_to_html
from pathlib import Path
from typing import List, Optional
import argparse
import json
import sys

from .identity_constants import __author__, __edition__, __version__, __website__
from .anomaly import Finding, _SEV_ORDER, detect_anomalies
from .baseline_diff import diff_is_clean, diff_snapshots, diff_to_dict, diff_to_text, list_baselines, load_baseline, save_baseline
from .collectors import Snapshot, _quiet_read, collect, load_dump_file
from .colour_design_system import no_color, set_no_color
from .config import CONFIG, _BASELINE_DIR
from .exports import flows_to_csv, flows_to_json, flows_to_txt
from .filter_sort import _SORT_KEYS, apply_filters, parse_filter_expr, sort_flows
from .geo_asn import ENRICH, classify_report, describe_remote, init_enrichment
from .interactive_modules import watch_loop
from .pcap_lite import parse_tcpdump_text, pcap_report_text, tcpdump_read_pcap
from .process_socket import process_socket_map
from .rendering import render_findings, render_flow_table, render_stats
from .ui_primitives import shorten

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OFlow --ss                               flows via ss (falls back to /proc)
  OFlow --proc --listen                    listening sockets from /proc/net
  OFlow --file dump.txt --anomalies        analyse a saved ss/netstat dump
  OFlow --ss --filter "proc=python class=public" --sort remote
  OFlow --json -o flows.json               full JSON export
  OFlow --baseline                         save ~/OFlow/baselines/default.json
  OFlow --diff --fail-on-drift             compare now vs default baseline
  OFlow --watch 5 --filter established     live new/closed flows
  OFlow --pcap capture.pcap                tcpdump -nn -r summary
  OFlow --tcpdump-text dump.txt            summarise exported tcpdump text
  OFlow --classify 8.8.8.8                 offline classification of one IP
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OFlow",
        description=f"OFlow {__version__} — Network Flow / Connection Session Analyzer "
                    f"({__website__}). Read-only; never sniffs or injects.",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_argument_group("source")
    src.add_argument("--ss", action="store_true", help="collect via `ss -antup`")
    src.add_argument("--netstat", action="store_true", help="collect via `netstat -antup`")
    src.add_argument("--proc", action="store_true", help="collect via /proc/net (default)")
    src.add_argument("--file", metavar="DUMP", help="saved ss/netstat/proc text or OFlow JSON")
    src.add_argument("--format", dest="dump_format", default="auto",
                     choices=["auto", "ss", "netstat", "proc"], help="dump format (default auto)")
    src.add_argument("--no-proc-map", action="store_true", help="skip /proc/<pid>/fd mapping")
    src.add_argument("-4", dest="only4", action="store_true", help="IPv4 only")
    src.add_argument("--tcp-only", action="store_true", help="skip UDP sockets")
    view = p.add_argument_group("view")
    view.add_argument("--listen", action="store_true", help="listening sockets only")
    view.add_argument("--established", action="store_true", help="established sessions only")
    view.add_argument("--filter", metavar="EXPR", default="", help='e.g. "port=22 proc=sshd"')
    view.add_argument("--sort", default="state", choices=list(_SORT_KEYS), help="sort key")
    view.add_argument("--reverse", action="store_true", help="reverse sort")
    view.add_argument("--limit", type=int, default=0, help="max rows (0 = all)")
    view.add_argument("--stats", action="store_true", help="print summary statistics")
    view.add_argument("--procmap", action="store_true", help="process ↔ socket map")
    view.add_argument("--classify-remotes", action="store_true", help="remote class report")
    view.add_argument("--classify", metavar="IP", help="classify one IP offline")
    view.add_argument("--enrich", metavar="JSON", help="local enrichment JSON file")
    an = p.add_argument_group("analysis")
    an.add_argument("--anomalies", action="store_true", help="run anomaly heuristics")
    an.add_argument("--baseline", nargs="?", const="default", metavar="NAME",
                    help="save snapshot as baseline (default name 'default')")
    an.add_argument("--diff", nargs="?", const="default", metavar="NAME",
                    help="diff current state vs baseline")
    an.add_argument("--fail-on-drift", action="store_true", help="exit 3 when diff shows drift")
    an.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="exit 4 if an anomaly at/above this severity exists")
    an.add_argument("--list-baselines", action="store_true", help="list saved baselines")
    an.add_argument("--pcap", metavar="FILE", help="summarise a .pcap via tcpdump -nn -r")
    an.add_argument("--tcpdump-text", metavar="FILE", help="summarise exported tcpdump -nn text")
    an.add_argument("--count", type=int, default=0, help="max packets to read from pcap")
    an.add_argument("--watch", type=int, metavar="SEC", help="live watch interval seconds")
    an.add_argument("--iterations", type=int, default=0, help="watch iterations (0 = forever)")
    out = p.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="JSON output")
    out.add_argument("--csv", action="store_true", help="CSV output")
    out.add_argument("--html", action="store_true", help="HTML page (flows, anomalies or --diff)")
    out.add_argument("-o", "--output", metavar="FILE", help="write output to file (.json, .csv and .html set the format)")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    out.add_argument("-V", "--version", action="version",
                     version=f"OFlow {__version__} — {__edition__} | {__author__} | {__website__}")
    return p

def _cli_snapshot(args: argparse.Namespace) -> Snapshot:
    if args.only4:
        CONFIG["include_ipv6"] = False
    if args.tcp_only:
        CONFIG["include_udp"] = False
    if args.file:
        p = Path(args.file).expanduser()
        if not p.is_file():
            print(f"[ERROR] dump file not found: {p}", file=sys.stderr)
            return Snapshot([], "file", ["not found"])
        snap = load_dump_file(p, args.dump_format)
        if args.only4:
            snap.flows = [f for f in snap.flows if f.family == 4]
        if args.tcp_only:
            snap.flows = [f for f in snap.flows if f.proto.startswith("tcp")]
        return snap
    src = "ss" if args.ss else "netstat" if args.netstat else "proc" if args.proc \
        else CONFIG.get("default_source", "auto")
    return collect(src, resolve=not args.no_proc_map)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ending = Path(args.output).suffix.lower() if args.output else ""
    args.json = args.json or (ending == ".json" and not args.csv)
    args.csv = args.csv or (ending == ".csv" and not args.json)
    html = args.html or (ending in (".html", ".htm") and not args.json and not args.csv)
    if args.no_color or html or args.json or args.csv or args.output:
        set_no_color(True)
    if args.enrich:
        if not ENRICH.load(args.enrich):
            for e in ENRICH.errors:
                print(f"[WARN] {e}", file=sys.stderr)
    else:
        init_enrichment()

    if args.classify:
        d = describe_remote(args.classify, 0)
        if args.json:
            return _emit(json.dumps(d, indent=2), args.output)
        return _emit("\n".join(f"{k:<11}: {v}" for k, v in d.items() if v), args.output)

    if args.list_baselines:
        rows = list_baselines()
        if args.json:
            return _emit(json.dumps([{"name": n, "count": c, "taken": t} for n, c, t in rows],
                                    indent=2), args.output)
        return _emit("\n".join(f"{n:<24} {c:>6}  {t}" for n, c, t in rows) or
                     f"(no baselines in {_BASELINE_DIR})", args.output)

    if args.pcap or args.tcpdump_text:
        if args.pcap:
            text, note = tcpdump_read_pcap(Path(args.pcap).expanduser(), args.count)
            label = Path(args.pcap).name
        else:
            tp = Path(args.tcpdump_text).expanduser()
            text, note, label = _quiet_read(tp), "", tp.name
        if text is None:
            print(f"[ERROR] {note or 'cannot read input'}", file=sys.stderr)
            return 2
        r = parse_tcpdump_text(text)
        if not r["packets"]:
            print("[ERROR] no tcpdump -nn packet lines recognised", file=sys.stderr)
            return 2
        if args.json:
            return _emit(json.dumps(r, indent=2, default=str), args.output)
        return _emit(pcap_report_text(r, label), args.output)

    if args.watch is not None:
        src = "ss" if args.ss else "netstat" if args.netstat else "proc" if args.proc else "auto"
        flt = parse_filter_expr(args.filter)
        if args.listen:
            flt.setdefault("view", []).append("listen")
        if args.established:
            flt.setdefault("view", []).append("established")
        watch_loop(src, args.watch, flt, args.iterations, args.json)
        return 0

    snap = _cli_snapshot(args)
    for n in snap.notes:
        print(f"[*] {n}", file=sys.stderr)
    if not snap.flows:
        print("[ERROR] no flows collected", file=sys.stderr)
        return 2

    if args.baseline:
        p = save_baseline(snap, args.baseline)
        if not p:
            print("[ERROR] cannot write baseline", file=sys.stderr)
            return 1
        print(f"[+] baseline saved {p} ({len(snap.flows)} flows)", file=sys.stderr)
        if not (args.json or args.csv or html or args.anomalies or args.stats):
            return 0

    if args.diff:
        base, msg = load_baseline(args.diff)
        if base is None:
            print(f"[ERROR] {msg}", file=sys.stderr)
            return 2
        d = diff_snapshots(base, snap)
        rc = _emit(json.dumps(diff_to_dict(d), indent=2, default=str) if args.json
                   else diff_to_html(d, diff_is_clean(d)) if html else diff_to_text(d), args.output)
        if rc:
            return rc
        return 3 if args.fail_on_drift and not diff_is_clean(d) else 0

    flt = parse_filter_expr(args.filter)
    if args.listen:
        flt.setdefault("view", []).append("listen")
    if args.established:
        flt.setdefault("view", []).append("established")
    flows = sort_flows(apply_filters(snap.flows, flt), args.sort, args.reverse)
    if args.limit > 0:
        flows = flows[: args.limit]

    if args.procmap:
        groups = process_socket_map(flows)
        if args.json:
            return _emit(json.dumps(groups, indent=2, default=str), args.output)
        lines = [f"{'PID':>7}  {'PROCESS':<18} {'USER':<10} {'EST':>4} {'REM':>4}  LISTEN"]
        for g in groups:
            lines.append(f"{g['pid'] or '-':>7}  {shorten(g['process'], 18):<18} "
                         f"{shorten(g['user'] or '-', 10):<10} {g['established']:>4} "
                         f"{len(g['remotes']):>4}  {' '.join(g['listen'])}")
        return _emit("\n".join(lines), args.output)

    if args.classify_remotes:
        rep = classify_report(flows)
        if args.json:
            return _emit(json.dumps(rep, indent=2, default=str), args.output)
        lines = [f"{a:<40} {d['class']:<11} {d['count']:>4}  {','.join(map(str, d['ports']))}"
                 for a, d in sorted(rep["remotes"].items(), key=lambda x: -x[1]["count"])]
        return _emit("\n".join(lines) or "(no remote endpoints)", args.output)

    findings: Optional[List[Finding]] = None
    if args.anomalies or args.fail_on:
        findings = detect_anomalies(flows)
    rc = 0
    if args.json:
        rc = _emit(flows_to_json(snap, flows, findings), args.output)
    elif args.csv:
        rc = _emit(flows_to_csv(flows), args.output)
    elif html:
        rc = _emit(flows_to_html(snap, flows, findings), args.output)
    elif args.output:
        rc = _emit(flows_to_txt(snap, flows, findings), args.output)
    else:
        if args.stats:
            render_stats(snap, flows)
            print()
        if findings is not None and args.anomalies:
            render_findings(findings)
        if not (args.anomalies and not args.filter and not args.listen and not args.established):
            render_flow_table(flows, limit=0)
    if args.fail_on and findings:
        floor = _SEV_ORDER[args.fail_on]
        if any(_SEV_ORDER.get(x.severity, 0) >= floor for x in findings):
            return rc or 4
    return rc
