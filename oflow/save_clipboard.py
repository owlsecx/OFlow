from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import shutil
import subprocess
import sys

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .ui_primitives import ask, ask_yes, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════


def _write_target(target: Path, result: str | bytes) -> None:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(result, (bytes, bytearray)):
            target.write_bytes(result)
        else:
            target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    except Exception as e:  # noqa: BLE001
        err(f"Save failed: {e}")

def offer_save(result: str | bytes, default_name: str) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if not ask_yes("Save to file?"):
        return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = ask("Choose location", "1")
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = ask("Full save path (file or directory)").strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            if custom_p.exists() and not ask_yes(f"File exists: {custom_p}. Overwrite?"):
                info("Save cancelled."); return
            _write_target(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()

    fname  = ask("Filename", default_name)
    target = base_dir / fname
    if target.exists() and not ask_yes(f"File exists: {target}. Overwrite?"):
        info("Save cancelled."); return
    _write_target(target, result)

def copy_to_clipboard(text: str) -> Tuple[bool, str]:
    data = text.encode()
    candidates: List[List[str]] = []
    if sys.platform == "darwin":
        candidates = [["pbcopy"]]
    elif sys.platform == "win32":
        candidates = [["clip"]]
        data = text.encode("utf-16-le")
    else:
        candidates = [["xclip", "-selection", "clipboard"],
                      ["xsel", "--clipboard", "--input"],
                      ["wl-copy"]]
    last = "no clipboard utility found (install xclip, xsel or wl-clipboard)"
    for cmd in candidates:
        if not shutil.which(cmd[0]):
            continue
        try:
            subprocess.run(cmd, input=data, check=True, capture_output=True, timeout=5)
            return True, cmd[0]
        except subprocess.TimeoutExpired:
            last = f"{cmd[0]} timed out"
        except (subprocess.CalledProcessError, OSError) as e:
            last = f"{cmd[0]} failed: {e}"
    return False, last

def offer_clipboard(result: str | bytes) -> None:
    if not CONFIG.get("clipboard", True):
        return
    if not ask_yes("Copy to clipboard?"):
        return
    text = result if isinstance(result, str) else result.decode("utf-8", errors="replace")
    good, how = copy_to_clipboard(text)
    if good:
        ok(f"Copied to clipboard ({how}).")
    else:
        err(f"Clipboard unavailable: {how}")

def menu_choice(options: Dict[str, str], prompt: str = "Choose") -> Optional[str]:
    """Display a numbered menu and return the key chosen."""
    for k, v in options.items():
        print(f"  {color('['+k+']', C.GREEN)}  {color(v, C.WHITE)}")
    print()
    try:
        ch = input(color(f"  [»] {prompt}: ", C.CYAN)).strip().upper()
    except EOFError:
        return None
    if ch not in options:
        err("Invalid choice."); return None
    return ch

def get_path_input(prompt: str = "File path") -> Optional[Path]:
    raw = ask(prompt).strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if not p.exists():
        err(f"Not found: {raw}"); return None
    if not p.is_file():
        err(f"Not a file: {raw}"); return None
    return p

def read_text_file(p: Path, limit: int = 64 * 1024 * 1024) -> Optional[str]:
    try:
        size = p.stat().st_size
        if size > limit:
            err(f"File too large ({size:,} bytes, limit {limit:,}).")
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        err(f"Permission denied: {p}")
    except OSError as e:
        err(f"Read error: {e}")
    return None

def get_text_input(prompt: str = "  [*] Paste text. Blank line to finish.") -> str:
    print(color(prompt, C.DIM))
    lines: list = []
    while True:
        try:
            line = input(color("  │  ", C.DIM))
        except EOFError:
            break
        if line == "":
            if lines:
                break
            print(color("  [!] Input required.", C.ORANGE))
            continue
        lines.append(line)
    return "\n".join(lines)
