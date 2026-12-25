"""Inventory and dual-denominator reconciliation (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.4, §4.9 and SWR21-009:
- Reconciles `known_language + unknown_language + excluded == total_files`.
- Tracks dual denominators: `snapshot_total` (entire frozen snapshot) vs
  `plan_scoped_total` (scoped source units excluding binaries & `cont:` continuations).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import InvalidInputError


def _is_continuation_unit(u: Dict[str, Any]) -> bool:
    uid = str(u.get("unit_id") or "")
    return (
        uid.startswith("cont:")
        or u.get("batch_kind") == "continuation"
        or bool(u.get("parent_unit_id"))
    )


def reconcile(
    manifest: Any,
    discovered_total: Optional[int] = None,
    strict: bool = False,
    *,
    plan: Optional[Dict[str, Any]] = None,
    units: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Reconcile snapshot inventory and plan-scoped unit counts."""
    files = list(
        getattr(manifest, "files", None)
        or (manifest.get("files", []) if isinstance(manifest, dict) else [])
    )
    excluded = list(
        getattr(manifest, "excluded", None)
        or (manifest.get("excluded", []) if isinstance(manifest, dict) else [])
    )

    included = len(files)
    excluded_count = len(excluded)
    unknown_files = [f for f in files if f.get("language", "unknown") == "unknown"]
    unknown_count = len(unknown_files)
    known_count = included - unknown_count
    binary_count = sum(1 for f in files if f.get("is_binary") or f.get("encoding") == "binary")

    by_language: Dict[str, int] = {}
    by_component: Dict[str, int] = {}
    for f in files:
        lang = f.get("language", "unknown")
        comp = f.get("component", "default")
        by_language[lang] = by_language.get(lang, 0) + 1
        by_component[comp] = by_component.get(comp, 0) + 1

    total = discovered_total if discovered_total is not None else included + excluded_count
    three_way_total = known_count + excluded_count + unknown_count
    reconciled = (
        known_count + unknown_count == included
        and sum(by_language.values()) == included
        and three_way_total == total
    )

    raw_units = list(units if units is not None else ((plan or {}).get("units") or []))
    original_units = [u for u in raw_units if isinstance(u, dict) and not _is_continuation_unit(u)]
    continuation_units = [u for u in raw_units if isinstance(u, dict) and _is_continuation_unit(u)]

    denoms = (
        getattr(manifest, "denominators", None)
        or (manifest.get("denominators") if isinstance(manifest, dict) else None)
        or {}
    )
    plan_denoms = (plan or {}).get("denominators") if isinstance(plan, dict) else None
    snapshot_total = int(denoms.get("snapshot_total", included))
    plan_scoped_total = int(
        (plan_denoms or {}).get(
            "plan_scoped_total",
            denoms.get("plan_scoped_total", included - binary_count),
        )
    )

    summary: Dict[str, Any] = {
        "included": included,
        "known_language": known_count,
        "unknown_language": unknown_count,
        "binary_inventoried": binary_count,
        "excluded": excluded_count,
        "total_files": total,
        "snapshot_total": snapshot_total,
        "plan_scoped_total": plan_scoped_total,
        "original_unit_count": len(original_units),
        "continuation_unit_count": len(continuation_units),
        "by_language": dict(sorted(by_language.items())),
        "by_component": dict(sorted(by_component.items())),
        "included_plus_excluded_plus_unknown": three_way_total,
        "reconciled": reconciled,
    }

    if strict and not reconciled:
        raise InvalidInputError(
            "Inventory reconciliation failed: "
            f"known({known_count}) + excluded({excluded_count}) + "
            f"unknown_language({unknown_count}) = {three_way_total} != total_files({total})"
        )

    return summary
