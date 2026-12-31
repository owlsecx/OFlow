from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import re

from .identity_constants import __website__
from .anomaly import spike_findings
from .collectors import Snapshot
from .config import _BASELINE_DIR
from .geo_asn import classify_ip

# ═══════════════════════════════════════════════════════════════
# BASELINE / DIFF
# ═══════════════════════════════════════════════════════════════


def _safe_name(name: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip()) or "baseline"
    return name if name.endswith(".json") else name + ".json"

def save_baseline(snap: Snapshot, name: str = "default") -> Optional[Path]:
    target = Path(name).expanduser()
    if not (target.is_absolute() or "/" in name):
        target = _BASELINE_DIR / _safe_name(name)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(snap.to_dict(), indent=2), encoding="utf-8")
        return target
    except OSError:
        return None

def resolve_baseline_path(name: str) -> Path:
    p = Path(name).expanduser()
    if p.exists():
        return p
    return _BASELINE_DIR / _safe_name(name)

def load_baseline(name: str = "default") -> Tuple[Optional[Snapshot], str]:
    p = resolve_baseline_path(name)
    if not p.exists():
        return None, f"baseline not found: {p}"
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return None, f"cannot read baseline {p}: {e}"
    if not isinstance(d, dict) or "flows" not in d:
        return None, f"{p} is not an OFlow baseline"
    return Snapshot.from_dict(d), str(p)

def list_baselines() -> List[Tuple[str, int, str]]:
    out = []
    if not _BASELINE_DIR.exists():
        return out
    for p in sorted(_BASELINE_DIR.glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            out.append((p.stem, int(d.get("count", len(d.get("flows", [])))),
                        str(d.get("taken", "?"))))
        except (OSError, json.JSONDecodeError, ValueError):
            out.append((p.stem, -1, "unreadable"))
    return out

def diff_snapshots(base: Snapshot, cur: Snapshot) -> Dict[str, Any]:
    bl = {f.key(): f for f in base.flows if f.is_listener}
    cl = {f.key(): f for f in cur.flows if f.is_listener}
    b_remotes = {f.raddr for f in base.flows if not f.is_listener and f.raddr not in ("0.0.0.0", "::")}
    c_remotes = {f.raddr for f in cur.flows if not f.is_listener and f.raddr not in ("0.0.0.0", "::")}
    b_procs = {f.process for f in base.flows if f.process}
    c_procs = {f.process for f in cur.flows if f.process}
    b_pairs = {(f.process or "-", f.raddr, f.rport) for f in base.flows if not f.is_listener}
    new_conn_flows = [f for f in cur.flows if not f.is_listener and f.raddr in (c_remotes - b_remotes)]
    new_pairs = [f for f in cur.flows if not f.is_listener and
                 (f.process or "-", f.raddr, f.rport) not in b_pairs and f.raddr in b_remotes]
    return {
        "baseline_taken": base.taken, "current_taken": cur.taken,
        "baseline_count": len(base.flows), "current_count": len(cur.flows),
        "new_listeners":  [cl[k] for k in sorted(set(cl) - set(bl))],
        "gone_listeners": [bl[k] for k in sorted(set(bl) - set(cl))],
        "new_remotes":    sorted(c_remotes - b_remotes),
        "gone_remotes":   sorted(b_remotes - c_remotes),
        "new_remote_flows": new_conn_flows,
        "new_pairs":      new_pairs,
        "new_processes":  sorted(c_procs - b_procs),
        "gone_processes": sorted(b_procs - c_procs),
        "spikes":         spike_findings(cur.flows, base.flows),
    }

def diff_is_clean(d: Dict[str, Any]) -> bool:
    return not (d["new_listeners"] or d["new_remotes"] or d["new_processes"] or d["spikes"])

def diff_to_dict(d: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(d)
    for k in ("new_listeners", "gone_listeners", "new_remote_flows", "new_pairs"):
        out[k] = [f.to_dict() for f in d[k]]
    out["spikes"] = [s.to_dict() for s in d["spikes"]]
    return out

def diff_to_text(d: Dict[str, Any]) -> str:
    lines = [f"OFlow baseline diff — {__website__}",
             f"baseline : {d['baseline_taken']}  ({d['baseline_count']} flows)",
             f"current  : {d['current_taken']}  ({d['current_count']} flows)", ""]

    def block(title: str, items: List[str]) -> None:
        lines.append(f"[{title}] {len(items)}")
        for it in items[:200]:
            lines.append(f"   {it}")
        lines.append("")
    block("+ NEW LISTENERS", [f"{f.proto}/{f.lport} {f.local} {f.proc_label}"
                              for f in d["new_listeners"]])
    block("- GONE LISTENERS", [f"{f.proto}/{f.lport} {f.local} {f.proc_label}"
                               for f in d["gone_listeners"]])
    block("+ NEW REMOTES", [f"{r} ({classify_ip(r)[0]})" for r in d["new_remotes"]])
    block("- GONE REMOTES", d["gone_remotes"])
    block("+ NEW PROCESS→REMOTE PAIRS", [f"{f.proc_label} → {f.remote}" for f in d["new_pairs"]])
    block("+ NEW PROCESSES WITH SOCKETS", d["new_processes"])
    block("- PROCESSES GONE", d["gone_processes"])
    block("! SPIKES", [s.title for s in d["spikes"]])
    lines.append("RESULT: " + ("no drift" if diff_is_clean(d) else "DRIFT DETECTED"))
    return "\n".join(lines)
