"""Cohesive packet-sizing, gap-hole predicate, and continuation helpers (`auditkit.app`).

Extracted from `service.py` to keep `AuditService` focused on orchestration.
Zero third-party dependencies.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from auditkit.analysis.packets import FIXED_PROMPT_TOKEN_ESTIMATE
from auditkit.contracts.gates import classify_overflow_payload
from auditkit.reporting.coverage import subtract_intervals

PACKET_CONTINUATION_MAX_DEPTH = 8
PACKET_CONTINUATION_BUDGET_CHARS = 11200
CONTINUATION_DEFAULT_CHARS_PER_LINE = 80

# 20-word append-only strong-signal category wordlist (SDR21-056 / SWR21-027 / STR21-153).
STRONG_SIGNAL_CATEGORY_MARKERS = (
    "auth",
    "permission",
    "token",
    "secret",
    "credential",
    "password",
    "crypt",
    "verif",
    "injection",
    "deserial",
    "overflow",
    "traversal",
    "race",
    "xxe",
    "privilege",
    "xss",
    "csrf",
    "redos",
    "spoof",
    "symlink",
)


def is_strong_signal_unexamined(text: str, markers: Tuple[str, ...] = STRONG_SIGNAL_CATEGORY_MARKERS) -> bool:
    """Return True when an unexamined-category declaration hits any strong-signal marker."""
    t = (text or "").lower()
    return any(marker in t for marker in markers)


def coverage_hole_payloads(accounting_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Single source of the hole-vs-bookkeeping predicate (`sf-004`/`sf-007`/`F12`)."""
    holes: List[Dict[str, Any]] = []
    for e in accounting_events:
        payload = e.get("payload") or {}
        gap_kind = payload.get("gap_kind")
        is_hole = gap_kind in (
            "coverage_gap",
            "termination_uncertain_budget_retained",
        ) or (
            gap_kind
            in (
                "hunter_overflow",
                "packet_overflow",
                "skipped_ranges",
                "unresolved_skipped_ranges",
            )
            and classify_overflow_payload(payload) == "uncovered_tail"
        )
        if is_hole:
            holes.append(payload)
    return holes


def unmet_context_hole_payloads(
    missing_ranges_by_unit: Dict[str, List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    """Render interval-diff set as hole payloads (shared predicate source)."""
    entries: List[Dict[str, Any]] = []
    for uid in sorted(missing_ranges_by_unit):
        ranges = missing_ranges_by_unit[uid]
        span = ", ".join(
            f"{r.get('path', '?')}:{r.get('line_start', '?')}-{r.get('line_end', '?')}"
            for r in ranges[:6]
        )
        more = f" (+{len(ranges) - 6} more)" if len(ranges) > 6 else ""
        entries.append(
            {
                "gap_kind": "unmet_context",
                "task_id": uid,
                "unit_id": uid,
                "dimension": "context_supplied",
                "reason": f"planned audit ranges lack context_supplied coverage: {span}{more}",
                "missing_ranges": ranges,
            }
        )
    return entries


def continuation_config(
    run_path: Path,
    *,
    default_depth: int = PACKET_CONTINUATION_MAX_DEPTH,
    default_budget: int = PACKET_CONTINUATION_BUDGET_CHARS,
) -> Tuple[int, int]:
    """Read operator-tunable continuation depth and budget bounds from `config.json`."""
    try:
        cfg = json.loads((Path(run_path) / "config.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        cfg = {}
    depth = cfg.get("packet_continuation_max_depth", default_depth)
    budget = cfg.get("packet_continuation_budget_chars", default_budget)
    try:
        depth = max(1, int(depth))
    except (TypeError, ValueError):
        depth = default_depth
    try:
        budget = max(200, int(budget))
    except (TypeError, ValueError):
        budget = default_budget
    return depth, budget


def manifest_widths(run_path: Path) -> Dict[str, Tuple[int, int]]:
    """Load `path -> (bytes, line_count)` from the frozen snapshot manifest."""
    try:
        manifest = json.loads(
            (Path(run_path) / "snapshot" / "manifest.json").read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    out: Dict[str, Tuple[int, int]] = {}
    for f in manifest.get("files", []):
        path = f.get("path", "")
        if path:
            out[path] = (
                max(0, int(f.get("bytes", 0) or 0)),
                max(1, int(f.get("line_count", 1) or 1)),
            )
    return out


def estimate_range_chars(
    ranges: Any,
    mf_widths: Dict[str, Tuple[int, int]],
    default_per_line: Optional[int] = None,
) -> int:
    """Estimated rendered characters for `{path, line_start, line_end}` ranges."""
    if default_per_line is None:
        default_per_line = CONTINUATION_DEFAULT_CHARS_PER_LINE
    est = 0
    for rr in ranges or []:
        if not isinstance(rr, dict):
            continue
        rpath = str(rr.get("path") or "")
        rs = int(rr.get("line_start", 1) or 1)
        re_ = int(rr.get("line_end", rs) or rs)
        nb, nl = mf_widths.get(rpath, (0, 0))
        per_line = (max(1, nb // nl) if nb else default_per_line) + 8
        est += max(1, re_ - rs + 1) * per_line
    return est


def effective_packet_max_chars(cfg: Any) -> int:
    """Effective per-packet character cap (`packet_max_chars` > window formula > `16000`)."""
    if isinstance(cfg, dict):
        pmc = cfg.get("packet_max_chars")
        if isinstance(pmc, int) and not isinstance(pmc, bool) and pmc >= 16000:
            return int(pmc)
        cwt = cfg.get("context_window_tokens")
        if isinstance(cwt, int) and not isinstance(cwt, bool) and cwt > 0:
            code_tokens = min(50000, int(cwt * 0.2))
            return max(16000, (FIXED_PROMPT_TOKEN_ESTIMATE + code_tokens) * 4)
    return 16000


def plan_unit_missing_ranges(
    plan_units: List[Dict[str, Any]],
    ctx_intervals_by_path: Dict[str, List[Tuple[int, int]]],
) -> Dict[str, List[Dict[str, Any]]]:
    """Subtract recorded `context_supplied` intervals from planned ranges per original unit (`A1`)."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    for pu in plan_units or []:
        if not isinstance(pu, dict):
            continue
        uid = str(pu.get("unit_id") or "")
        if not uid or uid.startswith("cont:") or pu.get("batch_kind") == "continuation":
            continue
        if pu.get("disposition", "deep_audit") == "inventory_only":
            continue
        missing: List[Dict[str, Any]] = []
        for rng in pu.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            rpath = str(rng.get("path") or "")
            rs, re_ = int(rng.get("line_start") or 0), int(rng.get("line_end") or 0)
            if rpath and rs >= 1 and re_ >= rs:
                missing.extend(
                    {"path": rpath, "line_start": a, "line_end": b}
                    for a, b in subtract_intervals(
                        [(rs, re_)], ctx_intervals_by_path.get(rpath, [])
                    )
                )
        if missing:
            out[uid] = missing
    return out
