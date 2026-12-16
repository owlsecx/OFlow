from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
import re
import shutil

from .collectors import run_tool
from .geo_asn import classify_ip, service_name
from .ui_primitives import fmt_duration

# ═══════════════════════════════════════════════════════════════
# PCAP-LITE  (tcpdump -nn text statistics — no sniffing)
# ═══════════════════════════════════════════════════════════════


_TD_LINE_RE = re.compile(
    r"^(?P<ts>\S+)?\s*(?:.*?\s)?(?P<fam>IP6?)\s+(?P<src>\S+)\s+>\s+(?P<dst>\S+?):\s?(?P<rest>.*)$")
_TD_LEN_RE  = re.compile(r"\blength\s+(\d+)")
_TD_FLAGS_RE = re.compile(r"Flags\s+\[([^\]]*)\]")

def _td_endpoint(tok: str, fam: str) -> Tuple[str, Optional[int]]:
    """tcpdump -nn writes host.port for both v4 and v6."""
    tok = tok.rstrip(",:")
    if fam == "IP":
        parts = tok.split(".")
        if len(parts) == 5 and parts[4].isdigit():
            return ".".join(parts[:4]), int(parts[4])
        return tok, None
    host, dot, port = tok.rpartition(".")
    if dot and port.isdigit() and ":" in host:
        return host, int(port)
    return tok, None

def _td_parse_ts(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        if re.match(r"^\d+\.\d+$", ts):
            return float(ts)
        m = re.match(r"^(\d\d):(\d\d):(\d\d)(?:\.(\d+))?$", ts)
        if m:
            h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
            frac = float("0." + m.group(4)) if m.group(4) else 0.0
            return h * 3600 + mi * 60 + s + frac
    except ValueError:
        pass
    return None

def parse_tcpdump_text(text: str, max_lines: int = 2_000_000) -> Dict[str, Any]:
    talkers_pkts: Counter = Counter()
    talkers_bytes: Counter = Counter()
    pairs: Counter = Counter()
    pair_bytes: Counter = Counter()
    dports: Counter = Counter()
    protos: Counter = Counter()
    syns: Counter = Counter()
    rsts: Counter = Counter()
    dns_q: Counter = Counter()
    conv: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    total = parsed = 0
    total_bytes = 0
    first_ts = last_ts = None
    for line in text.splitlines():
        total += 1
        if total > max_lines:
            break
        if " > " not in line:
            continue
        m = _TD_LINE_RE.match(line.strip())
        if not m:
            continue
        fam = m.group("fam")
        src, sport = _td_endpoint(m.group("src"), fam)
        dst, dport = _td_endpoint(m.group("dst"), fam)
        rest = m.group("rest")
        parsed += 1
        ts = _td_parse_ts(m.group("ts"))
        if ts is not None:
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
        lm = _TD_LEN_RE.search(rest)
        length = int(lm.group(1)) if lm else 0
        if "Flags [" in rest:
            proto = "tcp"
        elif rest.startswith("UDP") or (sport is not None and ("UDP" in rest or "?" in rest[:40]
                                                              or dport in (53, 123, 5353, 67, 68))):
            proto = "udp"
        elif "ICMP6" in rest or "ICMP" in rest:
            proto = "icmp"
        elif sport is not None:
            proto = "udp" if "udp" in rest.lower() else "tcp/udp"
        else:
            proto = "other"
        protos[proto] += 1
        total_bytes += length
        talkers_pkts[src] += 1
        talkers_bytes[src] += length
        pairs[(src, dst)] += 1
        pair_bytes[(src, dst)] += length
        if dport is not None:
            dports[(proto, dport)] += 1
        fm = _TD_FLAGS_RE.search(rest)
        if fm:
            flags = fm.group(1)
            if flags == "S":
                syns[(dst, dport)] += 1
            if "R" in flags:
                rsts[src] += 1
        if dport == 53:
            qm = re.search(r"\b(A|AAAA|TXT|MX|NS|CNAME|PTR|SRV|ANY)\?\s+(\S+)", rest)
            if qm:
                dns_q[qm.group(2).rstrip(".")] += 1
        a, b = sorted([f"{src}:{sport}", f"{dst}:{dport}"])
        ck = (proto, a, b)
        cv = conv.get(ck)
        if cv is None:
            cv = {"packets": 0, "bytes": 0, "first": ts, "last": ts}
            conv[ck] = cv
        cv["packets"] += 1
        cv["bytes"] += length
        if ts is not None:
            cv["first"] = ts if cv["first"] is None else min(cv["first"], ts)
            cv["last"] = ts if cv["last"] is None else max(cv["last"], ts)
    # scan heuristic: one source → many distinct dst ports with SYN only
    scanners: Dict[str, int] = {}
    syn_by_src: Dict[str, set] = defaultdict(set)
    for line in text.splitlines()[:max_lines]:
        if "Flags [S]," not in line:
            continue
        m = _TD_LINE_RE.match(line.strip())
        if not m:
            continue
        s, _ = _td_endpoint(m.group("src"), m.group("fam"))
        d, dp = _td_endpoint(m.group("dst"), m.group("fam"))
        syn_by_src[s].add((d, dp))
    for s, targets in syn_by_src.items():
        if len(targets) >= 25:
            scanners[s] = len(targets)
    duration = (last_ts - first_ts) if first_ts is not None and last_ts is not None else None
    if duration is not None and duration < 0:
        duration += 86400  # crossed midnight with HH:MM:SS timestamps
    top_conv = sorted(conv.items(), key=lambda kv_: (-kv_[1]["bytes"], -kv_[1]["packets"]))
    return {
        "lines": total, "packets": parsed, "bytes": total_bytes, "duration": duration,
        "protocols": protos.most_common(),
        "top_talkers": talkers_pkts.most_common(15),
        "top_talkers_bytes": talkers_bytes.most_common(15),
        "top_pairs": [((a, b), n, pair_bytes[(a, b)]) for (a, b), n in pairs.most_common(15)],
        "top_ports": dports.most_common(20),
        "syn_targets": syns.most_common(10),
        "rst_sources": rsts.most_common(10),
        "dns_queries": dns_q.most_common(15),
        "scanners": sorted(scanners.items(), key=lambda x: -x[1]),
        "conversations": [{"proto": k[0], "a": k[1], "b": k[2], **v} for k, v in top_conv[:25]],
    }

def tcpdump_read_pcap(path: Path, count: int = 0, timeout: int = 120) -> Tuple[Optional[str], str]:
    """Read (never capture) a pcap via `tcpdump -nn -r` and return its text."""
    if not shutil.which("tcpdump"):
        return None, ("tcpdump not installed — export the capture on another box with "
                      "`tcpdump -nn -r file.pcap > file.txt` and load the text instead")
    if not path.is_file():
        return None, f"not a file: {path}"
    cmd = ["tcpdump", "-nn", "-tt", "-r", str(path)]
    if count > 0:
        cmd[1:1] = ["-c", str(count)]
    out, note = run_tool(cmd, timeout=timeout)
    if out is None:
        return None, note
    return out, note

def pcap_report_text(r: Dict[str, Any], label: str = "") -> str:
    lines = [f"OFlow PCAP-lite summary {label}".rstrip(),
             f"lines read : {r['lines']:,}   packets parsed : {r['packets']:,}",
             f"bytes (L3 length sum) : {r['bytes']:,}",
             f"duration : {fmt_duration(r['duration'])}", ""]
    lines.append("protocols : " + ", ".join(f"{p}={n}" for p, n in r["protocols"]))
    lines.append("")
    lines.append("TOP TALKERS (packets)")
    for host, n in r["top_talkers"]:
        lines.append(f"   {host:<40} {n:>8}  {classify_ip(host)[0]}")
    lines.append("")
    lines.append("TOP PAIRS")
    for (a, b), n, by in r["top_pairs"]:
        lines.append(f"   {a} → {b}   pkts={n} bytes={by}")
    lines.append("")
    lines.append("TOP DESTINATION PORTS")
    for (proto, port), n in r["top_ports"]:
        lines.append(f"   {proto}/{port:<6} {service_name(port, proto) or '?':<16} {n}")
    if r["dns_queries"]:
        lines.append("")
        lines.append("DNS QUERIES")
        for q, n in r["dns_queries"]:
            lines.append(f"   {q:<50} {n}")
    if r["scanners"]:
        lines.append("")
        lines.append("POSSIBLE SCANNERS (SYN to ≥25 distinct targets)")
        for s, n in r["scanners"]:
            lines.append(f"   {s}  {n} targets")
    if r["rst_sources"]:
        lines.append("")
        lines.append("RST SOURCES")
        for s, n in r["rst_sources"]:
            lines.append(f"   {s:<40} {n}")
    return "\n".join(lines)
