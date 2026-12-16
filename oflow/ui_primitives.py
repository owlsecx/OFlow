from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Optional
import sys
import threading
import time

from .colour_design_system import C, _strip_ansi, color, no_color, terminal_width
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# UI PRIMITIVES
# ═══════════════════════════════════════════════════════════════


def print_header(title: str) -> None:
    w = min(terminal_width(), 70)
    print()
    print(color("─" * w, C.CYAN))
    print(color(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(color("─" * w, C.CYAN))

def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ok(msg: str)   -> None: print(f"  {color('[✔]', C.GREEN)} {color(msg, C.WHITE)}")
def err(msg: str)  -> None: print(f"  {color('[✘]', C.RED + C.BOLD)} {color(msg, C.WHITE)}")
def warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)} {color(msg, C.ORANGE)}")
def info(msg: str) -> None: print(f"  {color('[*]', C.YELLOW)} {color(msg, C.DIM)}")
def hint(msg: str) -> None: print(f"  {color('[→]', C.BLUE)} {color(msg, C.DIM)}")

def stamp(utc: bool = False) -> str:
    dt = datetime.now(timezone.utc) if utc else datetime.now()
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def file_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def hr(char: str = "─", w: Optional[int] = None) -> str:
    return color(char * (w or min(terminal_width(), 70)), C.DIM)

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct    = current / max(total, 1)
    filled = int(pct * width)
    bar    = color("█" * filled, C.GREEN) + color("░" * (width - filled), C.DIM)
    return f"  {bar} {color(f'{pct*100:5.1f}%', C.WHITE)} {color(label, C.DIM)}"

def mini_bar(value: int, maximum: int, width: int = 20) -> str:
    filled = int((value / max(maximum, 1)) * width)
    filled = max(1 if value else 0, filled)
    return color("█" * filled, C.GREEN) + color("░" * (width - filled), C.DIM)

def spinner(msg: str, func, *args, **kwargs):
    """Run func(*args) while showing a spinner; return its result."""
    if no_color() or not CONFIG.get("spinner", True):
        return func(*args, **kwargs)
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    result_box: list = [None]
    err_box:    list = [None]

    def worker():
        try:
            result_box[0] = func(*args, **kwargs)
        except Exception as e:  # noqa: BLE001
            err_box[0] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    i = 0
    while t.is_alive():
        frame = color(frames[i % len(frames)], C.CYAN)
        sys.stdout.write(f"\r  {frame} {color(msg, C.DIM)}")
        sys.stdout.flush()
        time.sleep(0.1)
        i += 1
    sys.stdout.write("\r" + " " * (len(msg) + 10) + "\r")
    sys.stdout.flush()
    if err_box[0]:
        raise err_box[0]
    return result_box[0]

def table(headers: List[str], rows: List[List[str]],
          col_colors: Optional[List[str]] = None) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(_strip_ansi(str(cell))))
    sep = "  " + "─┼─".join("─" * w for w in widths)
    hdr = "  " + " │ ".join(
        color(f"{h:<{widths[i]}}", C.CYAN + C.BOLD) for i, h in enumerate(headers)
    )
    print(hdr)
    print(color(sep, C.DIM))
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            if i >= len(widths):
                break
            clr = (col_colors[i] if col_colors and i < len(col_colors) else C.WHITE)
            visible_len = len(_strip_ansi(str(cell)))
            padding = " " * (widths[i] - visible_len)
            cells.append(color(str(cell), clr) + padding)
        print("  " + " │ ".join(cells))

def kv(key: str, value: Any, key_w: int = 22, clr: str = C.WHITE) -> None:
    print(f"  {color(f'{key:<{key_w}}', C.DIM)} {color(str(value), clr)}")

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        r = input(color(f"  [»] {prompt}{suffix}: ", C.CYAN)).strip()
    except EOFError:
        return default
    return r if r else default

def ask_yes(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    try:
        r = input(color(f"  [»] {prompt} [{d}]: ", C.YELLOW)).strip().lower()
    except EOFError:
        return default
    if not r:
        return default
    return r in ("y", "yes")

def ask_int(prompt: str, default: int, lo: int = 0, hi: int = 10 ** 9) -> int:
    raw = ask(prompt, str(default))
    try:
        v = int(raw)
    except ValueError:
        warn(f"Not a number — using {default}.")
        return default
    if v < lo or v > hi:
        warn(f"Out of range {lo}..{hi} — using {default}.")
        return default
    return v

def fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    if s < 86400:
        return f"{s // 3600}h{(s % 3600) // 60:02d}m"
    return f"{s // 86400}d{(s % 86400) // 3600:02d}h"

def shorten(s: str, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[: max(1, n - 1)] + "…"
