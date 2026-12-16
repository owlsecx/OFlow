from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
import json

# ═══════════════════════════════════════════════════════════════
# CONFIG / PERSISTENCE  (~/OFlow/config.json)
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OFlow"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"
_HISTORY_FILE = _APP_DIR / "history.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":            str(_APP_DIR),
    "clipboard":           True,
    "spinner":             True,
    "utc_timestamps":      False,
    "default_source":      "auto",      # auto | proc | ss | netstat
    "resolve_processes":   True,
    "include_ipv6":        True,
    "include_udp":         True,
    "table_limit":         60,
    "watch_interval":      5,
    "enrichment_file":     "",
    "fanout_threshold":    15,
    "fanin_threshold":     25,
    "high_port_floor":     20000,
    "spike_factor":        2.0,
    "spike_min_delta":     20,
    "synrecv_threshold":   30,
    "long_lived_seconds":  3600,
    "trusted_listen_ports": [22, 53, 80, 443, 631, 5353],
    "trusted_processes":   ["sshd", "systemd-resolve", "cupsd", "avahi-daemon",
                            "chronyd", "NetworkManager", "dhclient"],
    "max_history":         200,
}

def _ensure_app_dir() -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        return True
    except OSError:
        return False

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    if _CONFIG_FILE.exists():
        try:
            data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in _DEFAULT_CONFIG and type(v) is not type(_DEFAULT_CONFIG[k]) \
                            and not (isinstance(_DEFAULT_CONFIG[k], float) and isinstance(v, int)):
                        continue  # ignore wrongly typed values
                    cfg[k] = v
        except Exception:  # noqa: BLE001
            pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    if not _ensure_app_dir():
        return False
    try:
        _CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False),
                                encoding="utf-8")
        return True
    except Exception:  # noqa: BLE001
        return False

CONFIG = load_config()

def log_history(operation: str, summary: str, meta: Optional[Dict] = None) -> None:
    from .ui_primitives import stamp  # local import avoids import cycle
    if not _ensure_app_dir():
        return
    try:
        history: list = []
        if _HISTORY_FILE.exists():
            try:
                history = json.loads(_HISTORY_FILE.read_text(encoding="utf-8"))
                if not isinstance(history, list):
                    history = []
            except Exception:  # noqa: BLE001
                history = []
        entry: Dict[str, Any] = {
            "timestamp": stamp(CONFIG.get("utc_timestamps", False)),
            "operation": operation,
            "summary":   summary[:160],
        }
        if meta:
            entry.update(meta)
        history.append(entry)
        limit = int(CONFIG.get("max_history", 200))
        _HISTORY_FILE.write_text(json.dumps(history[-limit:], indent=2), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
