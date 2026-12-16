from __future__ import annotations

import os
import sys
import time
import traceback

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .geo_asn import init_enrichment
from .interactive_modules import module_anomaly, module_baseline, module_classify, module_flow_table, module_ingest, module_listeners, module_pcap, module_procmap, module_watch
from .settings_help_about import module_settings, show_about, show_help
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1", C.GREEN,   "Ingest",            "ss / netstat / /proc/net / dump file"),
    ("2", C.GREEN,   "Flow Table",        "sort & filter flows"),
    ("3", C.GREEN,   "Listeners vs Est.", "exposure of listening sockets"),
    ("4", C.CYAN,    "Classify Remotes",  "offline geo/ASN stub, bogons, services"),
    ("5", C.CYAN,    "Anomaly Hunt",      "reverse shells, fan-out, rare ports"),
    ("6", C.CYAN,    "Baseline / Diff",   "snapshot & detect drift"),
    ("7", C.MAGENTA, "PCAP-lite",         "tcpdump -nn text → stats"),
    ("8", C.MAGENTA, "Process Map",       "process ↔ socket join"),
    ("9", C.MAGENTA, "Live Watch",        "stream new / closed flows"),
    ("S", C.YELLOW,  "Settings",          "~/OFlow/config.json"),
    ("?", C.YELLOW,  "Help",              "filters & enrichment format"),
    ("A", C.YELLOW,  "About",             "version & environment"),
    ("X", C.RED,     "Exit",              ""),
]

_DISPATCH = {
    "1": module_ingest, "2": module_flow_table, "3": module_listeners,
    "4": module_classify, "5": module_anomaly, "6": module_baseline,
    "7": module_pcap, "8": module_procmap, "9": module_watch,
    "S": module_settings, "?": show_help, "A": show_about,
}

def main_menu() -> None:
    init_enrichment()
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}"
                  f"{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:  # noqa: BLE001 — never crash the menu
                err(f"Unexpected error: {e}")
                if os.environ.get("OFLOW_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'. Type ? for help.")
            time.sleep(1)
