from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import shutil
import sys

from .identity_constants import __author__, __edition__, __tool__, __version__, __website__
from .colour_design_system import C, _strip_ansi, color
from .config import CONFIG, _APP_DIR, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .geo_asn import ENRICH
from .ui_primitives import ask, ask_yes, err, hint, info, kv, ok, print_header, section, shorten, warn

# ═══════════════════════════════════════════════════════════════
# SETTINGS / HELP / ABOUT
# ═══════════════════════════════════════════════════════════════


_SETTING_HELP: Dict[str, str] = {
    "save_dir":           "default export directory",
    "clipboard":          "offer clipboard copy",
    "spinner":            "animated spinner while collecting",
    "utc_timestamps":     "timestamps in UTC",
    "default_source":     "auto | proc | ss | netstat",
    "resolve_processes":  "map sockets to processes via /proc/<pid>/fd",
    "include_ipv6":       "include tcp6/udp6",
    "include_udp":        "include UDP sockets",
    "table_limit":        "max rows printed (0 = all)",
    "watch_interval":     "seconds between watch refreshes",
    "enrichment_file":    "local JSON CIDR/host enrichment",
    "fanout_threshold":   "conns to one remote → finding",
    "fanin_threshold":    "sessions on one local port → finding",
    "high_port_floor":    "listener port ≥ this is 'rare high'",
    "spike_factor":       "× baseline counted as spike",
    "spike_min_delta":    "minimum absolute increase for spike",
    "synrecv_threshold":  "SYN_RECV count → flood finding",
    "long_lived_seconds": "age that counts as long-lived",
    "trusted_listen_ports": "listener ports never flagged",
    "trusted_processes":  "listener owners never flagged",
    "max_history":        "history entries kept",
}

def _coerce_setting(key: str, raw: str) -> Any:
    cur = _DEFAULT_CONFIG[key]
    if isinstance(cur, bool):
        if raw.lower() in ("1", "true", "yes", "on", "y"):
            return True
        if raw.lower() in ("0", "false", "no", "off", "n"):
            return False
        raise ValueError("expected true/false")
    if isinstance(cur, int):
        return int(raw)
    if isinstance(cur, float):
        return float(raw)
    if isinstance(cur, list):
        items = [x.strip() for x in raw.split(",") if x.strip()]
        if cur and isinstance(cur[0], int):
            return [int(x) for x in items]
        return items
    if key == "default_source" and raw not in ("auto", "proc", "ss", "netstat"):
        raise ValueError("expected auto/proc/ss/netstat")
    return raw

def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    keys = list(_DEFAULT_CONFIG)
    while True:
        print()
        for i, k in enumerate(keys, 1):
            v = CONFIG.get(k)
            vs = ",".join(map(str, v)) if isinstance(v, list) else str(v)
            print(f"  {color(f'[{i:>2}]', C.GREEN)} {color(f'{k:<22}', C.WHITE)} "
                  f"{color(shorten(vs, 30), C.CYAN):<30} {color(_SETTING_HELP.get(k, ''), C.DIM)}")
        print(f"  {color('[ R]', C.YELLOW)} {color('Reset to defaults', C.WHITE)}")
        print(f"  {color('[ B]', C.RED)} {color('Back', C.WHITE)}")
        print()
        ch = ask("Setting #").upper()
        if ch in ("", "B"):
            return
        if ch == "R":
            if ask_yes("Reset all settings?"):
                CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
                ok("Defaults restored." if save_config(CONFIG) else "Restored (not saved).")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        raw = ask(f"New value for {k}")
        if not raw and not isinstance(_DEFAULT_CONFIG[k], str):
            continue
        try:
            val = _coerce_setting(k, raw)
        except ValueError as e:
            err(f"Invalid value: {e}"); continue
        if k == "save_dir":
            p = Path(str(val)).expanduser()
            try:
                p.mkdir(parents=True, exist_ok=True)
                val = str(p.resolve())
            except OSError as e:
                err(f"Cannot create {p}: {e}"); continue
        if k == "enrichment_file" and val:
            if not ENRICH.load(str(val)):
                for e in ENRICH.errors:
                    err(e)
                continue
            ok(f"Enrichment loaded: {len(ENRICH.networks)} networks, {len(ENRICH.hosts)} hosts")
        CONFIG[k] = val
        if save_config(CONFIG):
            ok(f"{k} = {val}")
        else:
            warn(f"{k} = {val} (could not persist to {_CONFIG_FILE})")

def show_help() -> None:
    print_header("Help — OFlow")
    w = 64
    lines = [
        ("Ingest", "parse ss / netstat / /proc/net or a saved dump"),
        ("Flow Table", "sort + filter expression (state, port, proc ...)"),
        ("Listeners", "listening sockets & exposure vs established"),
        ("Classify", "offline private/public/bogon + service + JSON"),
        ("Anomalies", "reverse shells, fan-out, rare listeners, spikes"),
        ("Baseline/Diff", "snapshot, then find new listeners/remotes"),
        ("PCAP-lite", "tcpdump -nn text → top talkers / ports"),
        ("Proc Map", "/proc/<pid>/fd inode ↔ socket join"),
        ("Watch", "live new/closed flow stream"),
    ]
    print(color("  ┌" + "─" * w + "┐", C.CYAN))
    for name, desc in lines:
        body = f" {color(f'{name:<14}', C.GREEN)} {color(desc, C.WHITE)}"
        pad = w - len(_strip_ansi(body))
        print(color("  │", C.CYAN) + body + " " * max(0, pad) + color("│", C.CYAN))
    print(color("  └" + "─" * w + "┘", C.CYAN))
    section("Filter expression")
    for ex in ("listen", "established", "state=time_wait,close_wait", "port=22,443",
               "lport=8000-9000", "rport=https", "proc=python", "pid=1234",
               "remote=10.0.0.0/8", "remote=192.168.*", "class=public,bogon",
               "user=root", "family=6", "<free text>"):
        print(color(f"  │  {ex}", C.DIM))
    section("Enrichment file (optional, offline)")
    for ln in ('{ "networks": [{"cidr": "1.1.1.0/24", "label": "Cloudflare",',
               '               "asn": "AS13335", "country": "AU"}],',
               '  "hosts":    {"203.0.113.9": {"label": "lab-c2", "risk": "high"}},',
               '  "ports":    {"8443": "internal-api"} }'):
        print(color(f"  │  {ln}", C.DIM))
    section("Notes")
    hint("OFlow is read-only: no sniffing, no injection, no raw sockets.")
    hint("Run as root to map every socket to its process.")
    hint(f"Data dir: {_APP_DIR}")

def show_about() -> None:
    print_header("About")
    kv("Tool", f"{__tool__} — Network Flow / Connection Session Analyzer")
    kv("Version", f"{__version__} — {__edition__}")
    kv("Author", __author__)
    kv("Website", __website__)
    kv("Python", sys.version.split()[0])
    kv("ss", shutil.which("ss") or "not installed")
    kv("netstat", shutil.which("netstat") or "not installed")
    kv("tcpdump", shutil.which("tcpdump") or "not installed (PCAP-lite text mode only)")
    kv("/proc/net", "available" if Path("/proc/net/tcp").exists() else "unavailable")
    kv("Config", str(_CONFIG_FILE))
    kv("Baselines", str(_BASELINE_DIR))
