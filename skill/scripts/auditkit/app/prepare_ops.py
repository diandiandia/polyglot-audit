"""Cohesive prepare-time metadata, marker recovery, and recon-unit helpers (`auditkit.app`).

Extracted from `service.py` to keep `AuditService` focused on orchestration.
Zero third-party dependencies.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any, Dict, List

from auditkit.contracts.errors import LedgerCorruptError

PREPARE_IN_PROGRESS_MARKER = ".prepare_in_progress"
CANDIDATE_RATE_PRIOR = 4.4
ESCALATE_RATE_PRIOR = 0.5
RECON_UNIT_MAX_RANGES = 8


def normalize_fidelity_matrix(raw_matrix: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Normalize per-language parse fidelity entries into the closed `run_state` shape."""
    out: Dict[str, Dict[str, Any]] = {}
    for lang, item in (raw_matrix or {}).items():
        if not isinstance(item, dict):
            continue
        fid = str(item.get("fidelity") or "heuristic_regex")
        if fid not in ("ast_exact", "tool_assisted", "heuristic_regex"):
            fid = "heuristic_regex"
        entry: Dict[str, Any] = {
            "fidelity": fid,
            "platform_base": str(item.get("platform_base") or "platform_unknown"),
        }
        if item.get("tool"):
            entry["tool"] = str(item["tool"])
        if item.get("tool_version"):
            entry["tool_version"] = str(item["tool_version"])
        if item.get("reason"):
            entry["reason"] = str(item["reason"])
        out[str(lang)] = entry
    return out


def discard_interrupted_prepare(
    run_path: Path,
    *,
    marker_name: str = PREPARE_IN_PROGRESS_MARKER,
) -> None:
    """Recover an interrupted prepare directory unless `run.json` already reached `ready` (`L6`)."""
    run_json_path = run_path / "run.json"
    reached_ready = False
    if run_json_path.is_file():
        try:
            payload = json.loads(run_json_path.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and payload.get("state") == "ready":
                reached_ready = True
        except (OSError, ValueError):
            reached_ready = False
    if reached_ready:
        raise LedgerCorruptError(
            f"Run directory holds an interrupted prepare whose run.json already reached "
            f"'ready' (marker {marker_name} present). Inspect it and remove "
            f"the directory manually before re-running prepare: {run_path}"
        )
    shutil.rmtree(run_path)


def catalog_languages(knowledge_dir: Path) -> List[str]:
    """List languages covered by `knowledge_dir/languages/*/index.json`."""
    langs_dir = Path(knowledge_dir) / "languages"
    if not langs_dir.is_dir():
        return []
    return sorted(d.name for d in langs_dir.iterdir() if (d / "index.json").is_file())


def read_skill_version(skill_dir: Path) -> str:
    """Read skill version string from `skill_dir/VERSION`, returning `'unknown'` if absent."""
    try:
        return (Path(skill_dir) / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def read_knowledge_version(knowledge_dir: Path) -> str:
    """Compute content-derived `2.1-<7hex>` short hash of the knowledge tree."""
    kdir = Path(knowledge_dir)
    try:
        hasher = hashlib.sha256()
        files = sorted(p for p in kdir.rglob("*") if p.is_file())
        if not files:
            return "2.1.0"
        for p in files:
            hasher.update(p.relative_to(kdir).as_posix().encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(p.read_bytes())
        return f"2.1-{hasher.hexdigest()[:7]}"
    except OSError:
        return "2.1.0"


def load_plan(run_path: str | Path) -> Dict[str, Any]:
    """Load run plan, preferring `plan/plan.json` with read-only fallback to flat `plan.json`."""
    primary = Path(run_path) / "plan" / "plan.json"
    try:
        with open(primary, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        pass
    with open(Path(run_path) / "plan.json", "r", encoding="utf-8") as f:
        return json.load(f)


def build_recon_unit(
    units: List[Dict[str, Any]],
    snapshot_id: str,
    *,
    max_ranges: int = RECON_UNIT_MAX_RANGES,
) -> Dict[str, Any]:
    """Build deterministic per-run recon unit valid under `task_spec.schema.json`."""
    analyze_units = [
        u for u in units if u.get("disposition") in ("deep_audit", "triage_batch", "analyze")
    ]
    pool = analyze_units or list(units)
    sorted_pool = sorted(
        pool,
        key=lambda u: (0 if "T1" in str(u.get("tier", "")) else 1, str(u.get("unit_id", ""))),
    )
    ranges: List[Dict[str, Any]] = []
    languages: List[str] = []
    for u in sorted_pool:
        for r in u.get("ranges", []):
            ranges.append(
                {
                    "path": r["path"],
                    "line_start": r["line_start"],
                    "line_end": r["line_end"],
                }
            )
            languages.append(u.get("language", "unknown"))
        if len(ranges) >= max_ranges:
            break
    ranges = ranges[:max_ranges]

    dominant_language = "unknown"
    if languages:
        counts: Dict[str, int] = {}
        for lang in languages:
            counts[lang] = counts.get(lang, 0) + 1
        dominant_language = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    unit_id = "recon-" + hashlib.sha256(snapshot_id.encode("utf-8")).hexdigest()[:8]
    return {
        "schema_version": "2.1",
        "unit_id": unit_id,
        "snapshot_id": snapshot_id,
        "tier": "T1",
        "disposition": "deep_audit",
        "language": dominant_language,
        "ranges": ranges,
    }
