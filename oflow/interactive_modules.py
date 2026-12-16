from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, Optional
import json
import os
import shutil
import time

from .anomaly import _SEV_ORDER, detect_anomalies, sev_color, severity_summary
from .baseline_diff import diff_is_clean, diff_snapshots, diff_to_text, list_baselines, load_baseline, save_baseline
from .collectors import Snapshot, collect, load_dump_file
from .colour_design_system import C, color
from .config import CONFIG, _BASELINE_DIR, log_history
from .exports import offer_export
from .filter_sort import _SORT_KEYS, apply_filters, parse_filter_expr, sort_flows
from .flow_model import Flow
from .geo_asn import ENRICH, class_color, classify_ip, classify_report, describe_remote, service_name
from .pcap_lite import parse_tcpdump_text, pcap_report_text, tcpdump_read_pcap
from .process_socket import process_socket_map, read_proc_info
from .rendering import render_findings, render_flow_table, render_stats
from .save_clipboard import get_path_input, get_text_input, menu_choice, offer_clipboard, offer_save, read_text_file
from .ss_netstat import parse_dump
from .ui_primitives import ask, ask_int, ask_yes, err, file_stamp, fmt_duration, hint, info, kv, mini_bar, ok, print_header, section, shorten, spinner, stamp, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"snap": None}

def _choose_source() -> Optional[Snapshot]:
    section("Source")
    have_ss = bool(shutil.which("ss"))
    have_ns = bool(shutil.which("netstat"))
    opts = OrderedDict([
        ("1", "Live — /proc/net/{tcp,udp}[6] (always available on Linux)"),
        ("2", "Live — ss -antup" + ("" if have_ss else "   (not installed)")),
        ("3", "Live — netstat -antup" + ("" if have_ns else "   (not installed)")),
        ("4", "Saved dump file (ss / netstat / proc text or OFlow JSON)"),
        ("5", "Paste dump text"),
    ])
    if _LAST["snap"] is not None:
        opts["L"] = f"Re-use last snapshot ({len(_LAST['snap'].flows)} flows)"
    ch = menu_choice(opts, "Source")
    if ch is None:
        return None
    if ch == "L":
        return _LAST["snap"]
    if ch in ("1", "2", "3"):
        src = {"1": "proc", "2": "ss", "3": "netstat"}[ch]
        snap = spinner(f"Collecting flows via {src}…", collect, src)
        if snap.source != src and snap.flows:
            warn(f"{src} unavailable — fell back to {snap.source}.")
    elif ch == "4":
        p = get_path_input("Dump file path")
        if p is None:
            return None
        snap = load_dump_file(p)
    else:
        text = get_text_input()
        if not text:
            err("Nothing pasted."); return None
        flows, used = parse_dump(text, "auto", "paste")
        snap = Snapshot(flows, f"paste:{used}", [f"format detected: {used}"])
    if not snap.flows:
        err("No flows parsed.")
        for n in snap.notes:
            hint(n)
        return None
    ok(f"{len(snap.flows)} flow(s) loaded from {snap.source}.")
    _LAST["snap"] = snap
    return snap

def module_ingest() -> None:
    print_header("Ingest — ss / netstat / /proc/net / dump")
    snap = _choose_source()
    if not snap:
        return
    render_stats(snap)
    section("Flows (state order)")
    render_flow_table(sort_flows(snap.flows, "state"))
    log_history("ingest", f"{len(snap.flows)} flows from {snap.source}")
    offer_export(snap, stem="oflow_ingest")

def module_flow_table() -> None:
    print_header("Flow Table — sort & filter")
    snap = _choose_source()
    if not snap:
        return
    section("Filter")
    hint("examples: listen | established | state=time_wait | port=22,443 | port=8000-9000")
    hint("          proc=python | remote=10.0.0.0/8 | class=public | user=root | text")
    flt = parse_filter_expr(ask("Filter expression (Enter = all)"))
    section("Sort")
    keys = list(_SORT_KEYS)
    print("  " + "  ".join(color(f"[{i}]", C.GREEN) + color(k, C.WHITE)
                           for i, k in enumerate(keys, 1)))
    sk = ask("Sort key", "1")
    key = keys[int(sk) - 1] if sk.isdigit() and 1 <= int(sk) <= len(keys) else \
        (sk if sk in _SORT_KEYS else "state")
    rev = ask_yes("Reverse order?")
    flows = sort_flows(apply_filters(snap.flows, flt), key, rev)
    section(f"{len(flows)} of {len(snap.flows)} flows — sorted by {key}")
    render_flow_table(flows)
    if flows:
        lst = [f for f in flows if f.is_listener]
        est = [f for f in flows if f.is_established]
        info(f"listening: {len(lst)}   established: {len(est)}   other: {len(flows)-len(lst)-len(est)}")
    offer_export(snap, flows, stem="oflow_table")

def module_listeners() -> None:
    print_header("Listening Sockets vs Established Sessions")
    snap = _choose_source()
    if not snap:
        return
    lst = sort_flows([f for f in snap.flows if f.is_listener], "lport")
    section(f"Listening ({len(lst)})")
    rows = []
    for f in lst:
        scope = classify_ip(f.laddr)[0]
        exposure = {"unspecified": color("ALL IFACES", C.ORANGE), "loopback": color("local only", C.GREEN),
                    "public": color("PUBLIC", C.RED), "private": color("LAN", C.YELLOW)}.get(
                        scope, scope)
        rows.append([f.proto + ("6" if f.family == 6 else ""), str(f.lport),
                     service_name(f.lport, f.proto) or "-", f.laddr, exposure,
                     shorten(f.proc_label, 24), f.user or "-"])
    if rows:
        table(["Proto", "Port", "Service", "Bind", "Exposure", "Process/PID", "User"], rows,
              [C.DIM, C.CYAN, C.WHITE, C.WHITE, C.WHITE, C.MAGENTA, C.DIM])
    else:
        info("No listeners.")
    est = sort_flows([f for f in snap.flows if f.is_established], "remote")
    section(f"Established ({len(est)})")
    render_flow_table(est)
    offer_export(snap, lst + est, stem="oflow_listeners")

def module_classify() -> None:
    print_header("Geo/ASN Stub (offline) — classify remotes")
    if ENRICH.loaded:
        ok(f"Enrichment: {ENRICH.path} ({len(ENRICH.networks)} nets, {len(ENRICH.hosts)} hosts)")
    else:
        hint("No enrichment file loaded (Settings → enrichment_file, or --enrich FILE).")
    for e in ENRICH.errors:
        warn(e)
    print()
    print(color("  [1]", C.GREEN) + color("  Classify flows from a snapshot", C.WHITE))
    print(color("  [2]", C.GREEN) + color("  Classify a single IP / port", C.WHITE))
    print()
    ch = ask("Choose", "1")
    if ch == "2":
        a = ask("IP address")
        port = ask_int("Port (0 = none)", 0, 0, 65535)
        d = describe_remote(a, port)
        section(a)
        for k, v in d.items():
            if v:
                kv(k, v, clr=class_color(d["class"]) if k == "class" else C.WHITE)
        return
    snap = _choose_source()
    if not snap:
        return
    rep = classify_report(snap.flows)
    section("Remote classes")
    for cls, n in sorted(rep["by_class"].items(), key=lambda x: -x[1]):
        print(f"  {color(f'{cls:<12}', class_color(cls))} {n}")
    section("Remote endpoints")
    rows = []
    for addr, d in sorted(rep["remotes"].items(), key=lambda x: -x[1]["count"])[:80]:
        rows.append([addr, color(d["class"], class_color(d["class"])), str(d["count"]),
                     shorten(",".join(map(str, d["ports"])), 18),
                     shorten(",".join(d["processes"]) or "-", 20),
                     shorten(" ".join(x for x in (d.get("label", ""), d.get("asn", ""),
                                                  d.get("country", "")) if x) or "-", 24)])
    if rows:
        table(["Remote", "Class", "#", "Ports", "Processes", "Enrichment"], rows)
    section("Remote services")
    for svc, n in rep["services"][:20]:
        print(f"  {color(f'{svc:<24}', C.CYAN)} {n}")
    lines = [f"{a},{d['class']},{d['count']},{' '.join(map(str, d['ports']))},"
             f"{' '.join(d['processes'])},{d.get('label','')},{d.get('asn','')},{d.get('country','')}"
             for a, d in rep["remotes"].items()]
    payload = "remote,class,count,ports,processes,label,asn,country\n" + "\n".join(lines)
    offer_save(payload, f"oflow_classify_{file_stamp()}.csv")
    offer_clipboard(payload)

def module_anomaly() -> None:
    print_header("Anomaly Heuristics")
    snap = _choose_source()
    if not snap:
        return
    base = None
    names = list_baselines()
    if names and ask_yes("Compare against a saved baseline for spike detection?"):
        for i, (n, c, t) in enumerate(names, 1):
            print(f"  {color(f'[{i}]', C.GREEN)} {n:<20} {color(f'{c} flows  {t}', C.DIM)}")
        sel = ask("Baseline #", "1")
        if sel.isdigit() and 1 <= int(sel) <= len(names):
            base, msg = load_baseline(names[int(sel) - 1][0])
            if base is None:
                warn(msg)
    findings = detect_anomalies(snap.flows, base)
    section(f"Findings ({len(findings)})")
    render_findings(findings)
    if snap.proc_stats.get("denied"):
        warn("Some processes were not inspectable; run as root for full reverse-shell coverage.")
    log_history("anomaly", f"{len(findings)} findings", {"severity": severity_summary(findings)})
    offer_export(snap, None, findings, stem="oflow_anomaly")

def module_baseline() -> None:
    print_header("Baseline / Diff")
    opts = OrderedDict([("1", "Save new baseline"), ("2", "Diff current state vs baseline"),
                        ("3", "List baselines"), ("4", "Delete a baseline (local file)")])
    ch = menu_choice(opts, "Choose")
    if ch == "3" or ch == "4":
        names = list_baselines()
        if not names:
            info(f"No baselines in {_BASELINE_DIR}"); return
        table(["#", "Name", "Flows", "Taken"],
              [[str(i), n, str(c), t] for i, (n, c, t) in enumerate(names, 1)])
        if ch == "4":
            sel = ask("Delete #")
            if sel.isdigit() and 1 <= int(sel) <= len(names):
                p = _BASELINE_DIR / f"{names[int(sel)-1][0]}.json"
                if ask_yes(f"Really delete {p}?"):
                    try:
                        p.unlink(); ok("Deleted.")
                    except OSError as e:
                        err(f"Delete failed: {e}")
        return
    if ch == "1":
        snap = _choose_source()
        if not snap:
            return
        name = ask("Baseline name", "default")
        p = save_baseline(snap, name)
        if p:
            ok(f"Baseline saved → {color(str(p), C.CYAN)} ({len(snap.flows)} flows)")
            log_history("baseline", f"saved {p.name}")
        else:
            err("Could not write baseline.")
        return
    if ch == "2":
        name = ask("Baseline name or path", "default")
        base, msg = load_baseline(name)
        if base is None:
            err(msg); return
        ok(f"Loaded baseline {msg} ({len(base.flows)} flows, {base.taken})")
        cur = _choose_source()
        if not cur:
            return
        d = diff_snapshots(base, cur)
        render_diff(d)
        payload = diff_to_text(d)
        offer_save(payload, f"oflow_diff_{file_stamp()}.txt")
        offer_clipboard(payload)

def render_diff(d: Dict[str, Any]) -> None:
    def lst(title: str, items: List[str], clr: str) -> None:
        section(f"{title} ({len(items)})")
        if not items:
            print(color("  │  none", C.DIM)); return
        for it in items[:60]:
            print(color("  │  ", C.DIM) + color(it, clr))
        if len(items) > 60:
            print(color(f"  │  … {len(items) - 60} more", C.DIM))
    lst("+ New listeners", [f"{f.proto}/{f.lport:<6} {f.local:<28} {f.proc_label}"
                            for f in d["new_listeners"]], C.RED)
    lst("- Gone listeners", [f"{f.proto}/{f.lport:<6} {f.local:<28} {f.proc_label}"
                             for f in d["gone_listeners"]], C.DIM)
    lst("+ New remotes", [f"{r:<40} {classify_ip(r)[0]}" for r in d["new_remotes"]], C.ORANGE)
    lst("+ New process→remote pairs", [f"{f.proc_label} → {f.remote}" for f in d["new_pairs"]],
        C.YELLOW)
    lst("+ New processes with sockets", d["new_processes"], C.ORANGE)
    lst("! Spikes", [s.title for s in d["spikes"]], C.RED)
    print()
    if diff_is_clean(d):
        ok("No drift vs baseline.")
    else:
        warn("Drift detected vs baseline.")

def module_pcap() -> None:
    print_header("PCAP-lite — tcpdump text statistics (read-only)")
    print(color("  [1]", C.GREEN) + color("  Load exported `tcpdump -nn` text log", C.WHITE))
    print(color("  [2]", C.GREEN) + color("  Read a .pcap via `tcpdump -nn -r`", C.WHITE)
          + ("" if shutil.which("tcpdump") else color("  (tcpdump not installed)", C.DIM)))
    print(color("  [3]", C.GREEN) + color("  Paste tcpdump text", C.WHITE))
    print()
    ch = ask("Choose", "1")
    text: Optional[str] = None
    label = ""
    if ch == "2":
        p = get_path_input(".pcap path")
        if not p:
            return
        cnt = ask_int("Max packets (0 = all)", 0, 0, 10 ** 8)
        text, note = spinner("Reading capture with tcpdump…", tcpdump_read_pcap, p, cnt)
        if text is None:
            err(note); return
        if note:
            hint(note)
        label = p.name
    elif ch == "3":
        text = get_text_input()
        label = "paste"
    else:
        p = get_path_input("tcpdump text file")
        if not p:
            return
        text = read_text_file(p)
        label = p.name
    if not text:
        err("No input."); return
    r = parse_tcpdump_text(text)
    if not r["packets"]:
        err("No tcpdump-style packet lines recognised (expected `tcpdump -nn` output)."); return
    render_pcap(r)
    payload = pcap_report_text(r, label)
    log_history("pcap", f"{r['packets']} packets from {label}")
    fmt = ask("Save as [t]xt or [j]son", "t").lower()
    if fmt.startswith("j"):
        offer_save(json.dumps(r, indent=2, default=str), f"oflow_pcap_{file_stamp()}.json")
    else:
        offer_save(payload, f"oflow_pcap_{file_stamp()}.txt")
    offer_clipboard(payload)

def render_pcap(r: Dict[str, Any]) -> None:
    section("Overview")
    kv("Lines read", f"{r['lines']:,}")
    kv("Packets parsed", f"{r['packets']:,}", clr=C.CYAN)
    kv("Bytes (length sum)", f"{r['bytes']:,}")
    kv("Duration", fmt_duration(r["duration"]))
    kv("Protocols", ", ".join(f"{p}={n}" for p, n in r["protocols"]))
    if r["top_talkers"]:
        section("Top talkers (packets)")
        mx = r["top_talkers"][0][1]
        for h, n in r["top_talkers"][:10]:
            cls = classify_ip(h)[0]
            print(f"  {color(f'{shorten(h, 38):<38}', C.WHITE)} {mini_bar(n, mx)} "
                  f"{n:>7} {color(cls, class_color(cls))}")
    if r["top_pairs"]:
        section("Top pairs")
        table(["Source", "Destination", "Pkts", "Bytes"],
              [[shorten(a, 34), shorten(b, 34), str(n), str(by)] for (a, b), n, by in r["top_pairs"][:10]])
    if r["top_ports"]:
        section("Top destination ports")
        table(["Proto", "Port", "Service", "Pkts"],
              [[p, str(port), service_name(port, p) or "-", str(n)] for (p, port), n in r["top_ports"][:15]])
    if r["dns_queries"]:
        section("DNS queries")
        for q, n in r["dns_queries"][:10]:
            print(f"  {color(f'{shorten(q, 50):<50}', C.CYAN)} {n}")
    if r["scanners"]:
        section("Possible scanners")
        for s, n in r["scanners"]:
            warn(f"{s} sent SYN to {n} distinct targets")

def module_procmap() -> None:
    print_header("Process ↔ Socket Map")
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        hint("Not root — only your own processes can be mapped to sockets.")
    snap = _choose_source()
    if not snap:
        return
    groups = process_socket_map(snap.flows)
    section(f"{len(groups)} owner group(s)")
    rows = []
    for g in groups[:80]:
        rows.append([str(g["pid"] or "-"), shorten(g["process"], 18), g["user"] or "-",
                     shorten(" ".join(g["listen"]) or "-", 26), str(g["established"]),
                     str(len(g["remotes"])), shorten(g["cmdline"] or "-", 40)])
    table(["PID", "Process", "User", "Listening", "Est", "Remotes", "Cmdline"], rows,
          [C.DIM, C.MAGENTA, C.DIM, C.CYAN, C.GREEN, C.WHITE, C.DIM])
    unmapped = sum(1 for f in snap.flows if not f.pid)
    if unmapped:
        info(f"{unmapped} socket(s) without owning process (kernel, other users or TIME_WAIT).")
    if ask_yes("Drill into a PID?"):
        pid = ask("PID")
        sub = [f for f in snap.flows if str(f.pid) == pid]
        if sub:
            pi = read_proc_info(int(pid)) if pid.isdigit() else None
            if pi:
                kv("Name", pi.name); kv("Exe", pi.exe or "-"); kv("User", pi.user or "-")
                kv("PPID", pi.ppid); kv("Cmdline", shorten(pi.cmdline, 200) or "-")
            render_flow_table(sub)
        else:
            warn("No sockets for that PID in this snapshot.")
    payload = json.dumps(groups, indent=2, default=str)
    offer_save(payload, f"oflow_procmap_{file_stamp()}.json")
    offer_clipboard(payload)

def watch_loop(source: str, interval: int, flt: Optional[Dict[str, List[str]]] = None,
               iterations: int = 0, as_json: bool = False) -> None:
    """Re-collect every N seconds and print new/closed flows. Ctrl-C to stop."""
    prev: Dict[str, Flow] = {}
    n = 0
    interval = max(1, interval)
    try:
        while True:
            snap = collect(source)
            flows = apply_filters(snap.flows, flt or {})
            cur = {f"{f.proto}|{f.local}|{f.remote}|{f.state}": f for f in flows}
            ts = stamp(CONFIG.get("utc_timestamps", False))
            if n == 0:
                if as_json:
                    print(json.dumps({"ts": ts, "event": "start", "count": len(cur)}), flush=True)
                else:
                    print(color(f"[{ts}] watching {len(cur)} flows via {snap.source} "
                                f"every {interval}s — Ctrl-C to stop", C.CYAN), flush=True)
            else:
                added = [cur[k] for k in cur.keys() - prev.keys()]
                gone = [prev[k] for k in prev.keys() - cur.keys()]
                for f in added:
                    if as_json:
                        print(json.dumps({"ts": ts, "event": "new", **f.to_dict()}), flush=True)
                    else:
                        print(color(f"[{ts}] + ", C.GREEN) + f"{f.proto:<4} {f.state:<12} "
                              f"{f.local:<26} → {f.remote:<28} {f.proc_label}", flush=True)
                for f in gone:
                    if as_json:
                        print(json.dumps({"ts": ts, "event": "gone", **f.to_dict()}), flush=True)
                    else:
                        print(color(f"[{ts}] - ", C.DIM) + color(
                            f"{f.proto:<4} {f.state:<12} {f.local:<26} → {f.remote:<28} "
                            f"{f.proc_label}", C.DIM), flush=True)
                for fd in detect_anomalies(added):
                    if _SEV_ORDER.get(fd.severity, 0) >= 3:
                        if as_json:
                            print(json.dumps({"ts": ts, "event": "alert", **fd.to_dict()}), flush=True)
                        else:
                            print(color(f"[{ts}] ! {fd.severity.upper()} {fd.title}",
                                        sev_color(fd.severity)), flush=True)
            prev = cur
            n += 1
            if iterations and n >= iterations:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print(color("\n  [!] Watch stopped.", C.YELLOW))

def module_watch() -> None:
    print_header("Live Watch — new / closed flows")
    src = ask("Source (auto/proc/ss/netstat)", CONFIG.get("default_source", "auto"))
    iv = ask_int("Interval seconds", int(CONFIG.get("watch_interval", 5)), 1, 3600)
    flt = parse_filter_expr(ask("Filter expression (Enter = all)"))
    info("Press Ctrl-C to stop.")
    watch_loop(src, iv, flt)
