"""Cohesive analysis-pipeline normalization, priority, and attachment helpers (`auditkit.app`).

Extracted from `service.py` to keep `AuditService` focused on orchestration.
Zero third-party dependencies.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from auditkit.analysis.verifier import bounded_variant_search

VERIFY_TASK_PRIORITY = 30
CONNECTOR_EVALUATION_CAP = 200
CONNECTOR_EVALUATION_SCALE_CAP = 20000
VARIANT_SEARCH_MAX_VARIANTS = 5
VARIANT_SEARCH_MAX_FILES = 20

SECOND_OPINION_STRATEGY_CONTRACTS = {
    "heterogeneous": (
        "Strategy heterogeneous: the host should route this task to a different model "
        "than the one that produced the primary verdict."
    ),
    "reverse_challenge": (
        "Strategy reverse_challenge: adopt the adversarial perspective -- actively try to "
        "refute the primary verdict (missed guards, unreachable source, non-exploitable sink) "
        "and confirm only if the refutation fails."
    ),
}

_HUNT_TIER_PRIORITY = {"T1": 24, "T2": 20, "T3": 16, "T4": 10}
_HUNT_SURFACE_ADJUSTMENT = {"remote": 3, "local": 1, "internal": 0}
_STEP_HEAD_RE = re.compile(
    r"^\s*([A-Za-z0-9_./\\\-]+\.[A-Za-z][A-Za-z0-9]{1,8})(?::(\d+))?\s*[-–—]?\s*(.*)$",
    re.DOTALL,
)


def connector_pairing_estimate(n_frontiers: int, n_probes: int) -> int:
    """Pairing-evaluation budget for one connector pass (`X-03` single source)."""
    pairing_work = max(0, n_frontiers) * max(0, n_probes)
    cap = min(max(CONNECTOR_EVALUATION_CAP, pairing_work), CONNECTOR_EVALUATION_SCALE_CAP)
    return min(pairing_work, cap)


def hunt_dispatch_priority(
    unit: Dict[str, Any],
    *,
    verify_task_priority: int = VERIFY_TASK_PRIORITY,
) -> int:
    """Compute Hunt priority strictly below `verify_task_priority` (`DA-11`)."""
    tier = str(unit.get("tier") or "T4")
    surface = str(unit.get("surface_class") or "internal")
    priority = _HUNT_TIER_PRIORITY.get(tier, 10) + _HUNT_SURFACE_ADJUSTMENT.get(surface, 0)
    return min(priority, verify_task_priority - 1)


def normalize_trace_steps(steps: List[Any]) -> List[Dict[str, Any]]:
    """Normalize trace steps to `{path, line, role, note}` dicts without inventing anchors."""
    if not isinstance(steps, list):
        return []
    normalized: List[Dict[str, Any]] = []
    for idx, s in enumerate(steps):
        if isinstance(s, dict):
            normalized.append(s)
            continue
        text = str(s).strip()
        if not text:
            continue
        record: Dict[str, Any] = {}
        m = _STEP_HEAD_RE.match(text)
        if m:
            record["path"] = m.group(1)
            record["line"] = int(m.group(2)) if m.group(2) else None
            note = (m.group(3) or "").strip()
        else:
            note = text
        record["note"] = note or text
        if len(steps) >= 2:
            if idx == 0:
                record["role"] = "source"
            elif idx == len(steps) - 1:
                record["role"] = "sink"
            else:
                record["role"] = "hop"
        normalized.append(record)
    return normalized


def match_connect_attachments(
    run_path: Path,
    candidate: Dict[str, Any],
    finding: Dict[str, Any],
    *,
    max_attachments: int = 3,
) -> List[str]:
    """Return S3a neighborhood-attachment notes targeting this Sink (`SDR21-028`)."""
    targets: set = set()
    for src in (candidate, finding):
        if not isinstance(src, dict):
            continue
        sink = src.get("sink")
        if isinstance(sink, dict) and sink.get("path"):
            targets.add(str(sink["path"]))
        for key in ("probe_id", "candidate_id"):
            if src.get(key):
                targets.add(str(src[key]))
        prov = src.get("provenance")
        if isinstance(prov, dict):
            for member in prov.get("candidates") or []:
                targets.add(str(member))
    if not targets:
        return []
    att_path = Path(run_path) / "candidates" / "connect-attachments.json"
    if not att_path.is_file():
        return []
    try:
        loaded = json.loads(att_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(loaded, list):
        return []
    notes: List[str] = []
    for att in loaded:
        if not isinstance(att, dict):
            continue
        if str(att.get("target_ref") or "") not in targets:
            continue
        rec = att.get("record") if isinstance(att.get("record"), dict) else {}
        ep = rec.get("source") or rec.get("sink") or {}
        loc = f"{ep.get('path', '?')}:{ep.get('line', '?')}" if isinstance(ep, dict) else "?"
        notes.append(
            f"connect-attachment [{att.get('item_kind', 'unknown')}] {loc}: "
            f"{str(rec.get('hypothesis') or rec.get('note') or rec.get('reason') or 'unpaired half-chain context')[:300]}"
        )
        if len(notes) >= max_attachments:
            break
    return notes


def normalize_counter_evidence_anchors(
    run_path: Path,
    anchors: Any,
) -> List[Dict[str, Any]]:
    """Complete counter-evidence anchors using frozen snapshot manifest hashes."""
    manifest_path = Path(run_path) / "snapshot" / "manifest.json"
    snapshot_id = ""
    sha_by_path: Dict[str, str] = {}
    try:
        mf = json.loads(manifest_path.read_text(encoding="utf-8"))
        snapshot_id = str(mf.get("snapshot_id") or "")
        for entry in mf.get("files") or []:
            if isinstance(entry, dict) and entry.get("path"):
                sha_by_path[str(entry["path"])] = str(entry.get("sha256") or "")
    except (OSError, ValueError):
        pass
    out: List[Dict[str, Any]] = []
    for a in anchors or []:
        if not isinstance(a, dict):
            continue
        path = str(a.get("path") or "")
        line_start = int(a.get("line_start", a.get("line", 0)) or 0)
        line_end = int(a.get("line_end", a.get("line", line_start)) or line_start)
        norm: Dict[str, Any] = {
            "snapshot_id": str(a.get("snapshot_id") or snapshot_id),
            "path": path,
            "line_start": line_start,
            "line_end": line_end,
            "file_sha256": str(a.get("file_sha256") or sha_by_path.get(path, "")),
        }
        sym = str(a.get("symbol") or "")
        if sym:
            norm["symbol"] = sym
        out.append(norm)
    return out


def attach_variant_search(
    finding: Dict[str, Any],
    snapshot_data: Dict[str, Any],
    *,
    max_files: int = VARIANT_SEARCH_MAX_FILES,
    max_variants: int = VARIANT_SEARCH_MAX_VARIANTS,
) -> None:
    """Run bounded variant search and record matches + honest truncation on `finding`."""
    search = bounded_variant_search(
        snapshot_data["files"],
        finding,
        max_variants=max_variants,
        max_files=max_files,
    )
    reasons = [search["reason"]] if search["reason"] else []
    unsearched = list(search["unsearched_files"])
    if snapshot_data["unsearched_files"]:
        unsearched.extend(snapshot_data["unsearched_files"])
        reasons.append(
            f"Snapshot read cap {max_files}: read "
            f"{len(snapshot_data['files'])} of {snapshot_data['total_files']} "
            "manifest files; the remaining paths were not searched."
        )
    if snapshot_data["read_errors"]:
        reasons.append(
            f"{len(snapshot_data['read_errors'])} snapshot file(s) skipped "
            "because they could not be read: "
            + "; ".join(snapshot_data["read_errors"])
        )
    truncated = bool(
        search["truncated"] or snapshot_data["unsearched_files"] or snapshot_data["read_errors"]
    )
    finding["variants"] = [
        f"{v.get('path', '')}:{v.get('line', '')}" for v in search["variants"]
    ]
    finding["variant_search"] = {
        "schema_version": "2.1",
        "matches": search["variants"],
        "searched_files": search["searched_files"],
        "total_files": snapshot_data["total_files"],
        "truncated": truncated,
        "reason": "; ".join(reasons),
        "unsearched_files": unsearched,
    }


def second_opinion_strategy(run_path: Optional[Path]) -> str:
    """Read second-opinion strategy from `config.json` (`heterogeneous` default)."""
    cfg: Dict[str, Any] = {}
    if run_path is not None:
        try:
            cfg = json.loads((Path(run_path) / "config.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            cfg = {}
    mode = cfg.get("second_opinion_mode") if isinstance(cfg, dict) else None
    return mode if mode in SECOND_OPINION_STRATEGY_CONTRACTS else "heterogeneous"
