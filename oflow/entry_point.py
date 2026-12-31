from __future__ import annotations

from .interrupt import single_interrupt
import os
import sys
import traceback

from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except BrokenPipeError:
            try:
                sys.stdout = open(os.devnull, "w")
            except OSError:
                pass
            sys.exit(0)
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] {e}", file=sys.stderr)
            if os.environ.get("OFLOW_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:  # noqa: BLE001
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            if os.environ.get("OFLOW_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
