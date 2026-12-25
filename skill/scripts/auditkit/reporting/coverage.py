"""Interval coverage accounting and multi-dimensional coverage calculation.

Implements DSR-034 / SD-08 / SR-021:
- Five distinct coverage dimensions:
  1. inventoried: files and line intervals included in snapshot
  2. signal_scanned: scanned for source/sink/guard patterns
  3. context_supplied: packaged into worker prompt packets
  4. observed_read: documented read operations from worker logs
  5. review_claimed: lines explicitly evaluated in candidate/verdict trace
- Interval union algorithm prevents double-counting of overlapping chunks.
- Partial reads never erroneously inflate to full-file coverage.
- A dimension with no recorded intervals (e.g. missing worker logs for
  ``observed_read``) is disclosed as ``dimension_unknown`` — missing data is
  never reported as measured zero coverage (DSR-034 / SWR-021).
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.9
# SWR21-023 / SDR21-035:
# - 单一纯函数 coverage(manifest, intervals) -> CoverageReport
# - 按区间并集去重，防止 ~40 行重叠或多次打开重复计分
# - 五层维度: inventoried (双分母 snapshot_total / plan_scoped_total),
#   signal_scanned, context_supplied (扣例外/缺口), observed_read (缺失标 unknown),
#   verified_anchor (兼容保留 review_claimed)
# - XL 支持按组件分列 component_breakdown
#

from __future__ import annotations
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

FIVE_DIMENSIONS = (
    "inventoried",
    "signal_scanned",
    "context_supplied",
    "observed_read",
    "verified_anchor",
)

DIMENSION_ALIASES = {
    "review_claimed": "verified_anchor",
}


def compute_interval_union(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Compute minimal disjoint sorted intervals covering the union of inputs.

    Requirements: SWR-021(重叠只计一次), SWR21-023(区间并集去重)
    """
    valid = [(int(s), int(e)) for s, e in (intervals or []) if int(e) >= int(s) and int(s) >= 1]
    if not valid:
        return []

    sorted_ints = sorted(valid, key=lambda x: (x[0], x[1]))
    merged: List[Tuple[int, int]] = []

    curr_start, curr_end = sorted_ints[0]
    for s, e in sorted_ints[1:]:
        if s <= curr_end + 1:
            curr_end = max(curr_end, e)
        else:
            merged.append((curr_start, curr_end))
            curr_start, curr_end = s, e
    merged.append((curr_start, curr_end))
    return merged


def subtract_intervals(
    base: List[Tuple[int, int]], excluded: List[Tuple[int, int]]
) -> List[Tuple[int, int]]:
    """Subtract excluded (gap/skipped) intervals from base intervals without double-counting."""
    base_u = compute_interval_union(base)
    excl_u = compute_interval_union(excluded)
    if not base_u or not excl_u:
        return base_u

    result: List[Tuple[int, int]] = []
    for bs, be in base_u:
        segs = [(bs, be)]
        for es, ee in excl_u:
            next_segs: List[Tuple[int, int]] = []
            for ss, se in segs:
                if ee < ss or es > se:
                    next_segs.append((ss, se))
                else:
                    if es > ss:
                        next_segs.append((ss, es - 1))
                    if ee < se:
                        next_segs.append((ee + 1, se))
            segs = next_segs
            if not segs:
                break
        result.extend(segs)
    return result


def count_covered_lines(intervals: List[Tuple[int, int]]) -> int:
    """Return total unique covered lines from disjoint intervals.

    Requirements: SWR-021(覆盖行去重), SWR21-023(并集计数)
    """
    union_ints = compute_interval_union(intervals)
    return sum(e - s + 1 for s, e in union_ints if e >= s)


def _normalize_intervals_input(
    intervals: Any,
) -> Dict[str, Dict[str, List[Tuple[int, int]]]]:
    """Normalize either list-of-dicts or nested dict interval maps into
    ``{path: {dim: [(start, end), ...]}}``.
    """
    store: Dict[str, Dict[str, List[Tuple[int, int]]]] = {}

    def _add(path: str, dim: str, start: int, end: int) -> None:
        canonical = DIMENSION_ALIASES.get(dim, dim)
        p_entry = store.setdefault(path, {})
        p_entry.setdefault(canonical, []).append((int(start), int(end)))

    if isinstance(intervals, dict):
        for path, dims_map in intervals.items():
            if not isinstance(dims_map, dict):
                continue
            for dim, spans in dims_map.items():
                for item in spans or []:
                    if isinstance(item, dict):
                        _add(path, str(dim), item.get("start_line", 0), item.get("end_line", -1))
                    elif isinstance(item, (list, tuple)) and len(item) >= 2:
                        _add(path, str(dim), item[0], item[1])
    elif isinstance(intervals, list):
        for rec in intervals:
            if not isinstance(rec, dict):
                continue
            path = str(rec.get("path") or rec.get("file_path") or "")
            dim = str(rec.get("dimension") or rec.get("layer") or rec.get("source") or "")
            s = rec.get("start_line", rec.get("start"))
            e = rec.get("end_line", rec.get("end"))
            if path and dim and s is not None and e is not None:
                _add(path, dim, int(s), int(e))
    return store


def coverage(
    manifest: List[Dict[str, Any]] | Dict[str, Any],
    intervals: Any,
    *,
    plan_scoped_paths: Optional[Iterable[str]] = None,
    excluded_intervals: Any = None,
    gaps: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Pure v2.1 multi-dimensional interval-union coverage report function (SWR21-023).

    - Deduplicates ~40-line overlaps, chunk boundaries, and repeated opens.
    - Never promotes ``observed_read`` (opening/reading) to ``context_supplied``
      or ``verified_anchor``.
    - Computes dual denominators on ``inventoried``: ``snapshot_total`` and
      ``plan_scoped_total``.
    - Subtracts skipped/excluded intervals from ``context_supplied``.
    - Keeps ``observed_read`` as ``unknown`` when no read telemetry was recorded
      (reported as ``None`` / ``unknown``, never silent zero).
    - Emits XL ``component_breakdown`` when manifest files carry ``component``.
    """
    files = manifest.get("files", []) if isinstance(manifest, dict) else list(manifest or [])
    int_store = _normalize_intervals_input(intervals)
    excl_store = _normalize_intervals_input(excluded_intervals)
    for g in gaps or []:
        if not isinstance(g, dict) or not g.get("path"):
            continue
        gs = g.get("start_line") if g.get("start_line") is not None else g.get("line_start")
        ge = g.get("end_line") if g.get("end_line") is not None else g.get("line_end")
        if gs is not None and ge is not None:
            excl_store.setdefault(str(g["path"]), {}).setdefault("context_supplied", []).append(
                (int(gs), int(ge))
            )

    scoped_set: Optional[Set[str]] = (
        {str(p) for p in plan_scoped_paths} if plan_scoped_paths is not None else None
    )

    snapshot_total = 0
    plan_scoped_total = 0
    totals: Dict[str, int] = {dim: 0 for dim in FIVE_DIMENSIONS}
    dimensions_with_data: Set[str] = set()
    file_breakdown: List[Dict[str, Any]] = []
    comp_acc: Dict[str, Dict[str, Any]] = {}

    for f in files:
        path = str(f.get("path") or "")
        lc = int(f.get("line_count", 0) or 0)
        component = str(f.get("component") or f.get("component_id") or "")
        if scoped_set is not None:
            in_scope = path in scoped_set
        else:
            in_scope = bool(f.get("in_plan_scope", True))

        snapshot_total += lc
        if in_scope:
            plan_scoped_total += lc

        inv_ints = int_store.get(path, {}).get("inventoried") or ([(1, lc)] if lc > 0 else [])
        file_dim_lines: Dict[str, int] = {}
        for dim in FIVE_DIMENSIONS:
            raw_ints = inv_ints if dim == "inventoried" else list(int_store.get(path, {}).get(dim, []))
            if dim == "context_supplied":
                gap_ints = excl_store.get(path, {}).get("context_supplied", [])
                if gap_ints:
                    raw_ints = subtract_intervals(raw_ints, gap_ints)
            if lc > 0 and raw_ints:
                raw_ints = [(max(1, s), min(lc, e)) for s, e in raw_ints if min(lc, e) >= max(1, s)]
            elif lc == 0:
                raw_ints = []
            if raw_ints:
                dimensions_with_data.add(dim)
            covered = count_covered_lines(raw_ints)
            totals[dim] += covered
            file_dim_lines[dim] = covered

        file_breakdown.append({
            "path": path,
            "language": f.get("language", "unknown"),
            "component": component or None,
            "in_plan_scope": in_scope,
            "total_lines": lc,
            "coverage_lines": file_dim_lines,
        })

        if component:
            c_entry = comp_acc.setdefault(
                component,
                {
                    "component": component,
                    "total_files": 0,
                    "snapshot_lines": 0,
                    "plan_scoped_lines": 0,
                    "dimension_covered_lines": {d: 0 for d in FIVE_DIMENSIONS},
                },
            )
            c_entry["total_files"] += 1
            c_entry["snapshot_lines"] += lc
            if in_scope:
                c_entry["plan_scoped_lines"] += lc
            for dim in FIVE_DIMENSIONS:
                c_entry["dimension_covered_lines"][dim] += file_dim_lines[dim]

    dimension_unknown: Dict[str, bool] = {}
    dimension_unknown_reason: Dict[str, str] = {}
    for dim in FIVE_DIMENSIONS:
        has_data = dim in dimensions_with_data
        dimension_unknown[dim] = not has_data
        if not has_data:
            dimension_unknown_reason[dim] = (
                f"no interval records exist for dimension '{dim}'; "
                "missing data is reported as unknown, not as measured zero coverage"
            )

    denom_snapshot = snapshot_total or 1
    scoped_missing = not plan_scoped_total
    denom_scoped = plan_scoped_total if plan_scoped_total else denom_snapshot

    observed_unknown = dimension_unknown["observed_read"]
    dim_covered_compat = dict(totals)

    def _pct(dim: str, use_scoped: bool) -> Any:
        if dim == "observed_read" and observed_unknown:
            return None
        if use_scoped and scoped_missing:
            # Empty plan scope: percentages stay unknown instead of silently
            # swapping in the snapshot denominator.
            return None
        denom = denom_scoped if use_scoped else denom_snapshot
        return round((totals[dim] / denom) * 100, 2)

    # inventoried spans the whole snapshot; its percentage always uses the
    # snapshot denominator (a scoped denominator smaller than the snapshot
    # would otherwise push inventoried above 100%).
    dim_pct_compat: Dict[str, Any] = {
        dim: _pct(dim, use_scoped=(dim != "inventoried")) for dim in FIVE_DIMENSIONS
    }

    any_data = bool(dimensions_with_data)
    report: Dict[str, Any] = {
        "schema_version": "2.1",
        "total_files": len(files),
        "total_inventoried_lines": snapshot_total,
        "denominators": {
            "snapshot_total": snapshot_total,
            "plan_scoped_total": plan_scoped_total,
        },
        "dimension_covered_lines": dim_covered_compat,
        "dimension_values": {
            dim: ("unknown" if dimension_unknown[dim] else totals[dim])
            for dim in FIVE_DIMENSIONS
        },
        "dimension_percentages": dim_pct_compat,
        "snapshot_percentages": {
            dim: (None if (dim == "observed_read" and observed_unknown) else round((totals[dim] / denom_snapshot) * 100, 2))
            for dim in FIVE_DIMENSIONS
        },
        "dimension_unknown": dimension_unknown,
        "file_breakdown": file_breakdown,
        "component_breakdown": list(comp_acc.values()),
        "unknown": not any_data,
    }
    if dimension_unknown_reason:
        report["dimension_unknown_reason"] = dimension_unknown_reason
    if scoped_missing:
        report["dimension_percentages_unknown_reason"] = (
            "plan_scoped_total is 0 (empty plan scope); scoped dimension percentages are unknown"
        )
    if not any_data:
        report["unknown_reason"] = (
            "no manifest files and no recorded intervals; coverage accounting produced no data"
            if not files
            else "manifest present but all inventoried line counts are zero; no intervals exist"
        )
    return report


class CoverageCalculator:
    """Aggregates multi-dimensional coverage across files in a run."""

    def __init__(
        self,
        manifest_files: List[Dict[str, Any]],
        plan_scoped_paths: Optional[Iterable[str]] = None,
    ) -> None:
        """Seed the inventoried dimension and per-dimension interval stores."""
        self.manifest_files = manifest_files
        self.plan_scoped_paths = list(plan_scoped_paths) if plan_scoped_paths is not None else None
        self._intervals: Dict[str, Dict[str, List[Tuple[int, int]]]] = {}
        self._excluded: Dict[str, Dict[str, List[Tuple[int, int]]]] = {}

        for f in manifest_files:
            path = f["path"]
            lc = f.get("line_count", 0)
            self._intervals[path] = {
                "inventoried": [(1, lc)] if lc > 0 else [],
                "signal_scanned": [],
                "context_supplied": [],
                "observed_read": [],
                "verified_anchor": [],
                "review_claimed": [],
            }

    def record_interval(
        self,
        path: str,
        dimension: str,
        start_line: int,
        end_line: int,
    ) -> None:
        """Record a covered interval for a file and dimension."""
        canonical = DIMENSION_ALIASES.get(dimension, dimension)
        if path not in self._intervals:
            self._intervals[path] = {
                "inventoried": [],
                "signal_scanned": [],
                "context_supplied": [],
                "observed_read": [],
                "verified_anchor": [],
                "review_claimed": [],
            }
        self._intervals[path].setdefault(canonical, []).append((start_line, end_line))
        if canonical == "verified_anchor":
            self._intervals[path].setdefault("review_claimed", []).append((start_line, end_line))

    def record_excluded_interval(
        self,
        path: str,
        dimension: str,
        start_line: int,
        end_line: int,
    ) -> None:
        """Record an unexamined/skipped interval to subtract from coverage (SWR21-023).

        Excluded intervals (worker `skipped_ranges`, analysis gaps) are subtracted
        from ``context_supplied`` at summary time so unreviewed ranges never
        inflate the conditional-coverage claim (SD §3.4 四 G1).
        """
        canonical = DIMENSION_ALIASES.get(dimension, dimension)
        self._excluded.setdefault(str(path), {}).setdefault(canonical, []).append(
            (int(start_line), int(end_line))
        )



    def get_summary(self) -> Dict[str, Any]:
        """Compute aggregated coverage percentages and line totals."""
        report = coverage(
            self.manifest_files,
            self._intervals,
            plan_scoped_paths=self.plan_scoped_paths,
            excluded_intervals=self._excluded,
        )
        # Map verified_anchor -> review_claimed on legacy 5-key summary dicts
        legacy_dims = ("inventoried", "signal_scanned", "context_supplied", "observed_read", "review_claimed")
        def _remap(d: Dict[str, Any], default: Any = 0, *, preserve_none: bool = False) -> Dict[str, Any]:
            out: Dict[str, Any] = {}
            for k in legacy_dims:
                src = "verified_anchor" if k == "review_claimed" else k
                val = d.get(src, default)
                if val is None:
                    out[k] = None if preserve_none else default
                else:
                    out[k] = val
            return out

        report["dimension_covered_lines"] = _remap(report["dimension_covered_lines"], 0)
        report["dimension_percentages"] = _remap(report["dimension_percentages"], None, preserve_none=True)
        report["dimension_unknown"] = _remap(report["dimension_unknown"], True)
        if "dimension_unknown_reason" in report:
            unk_r = dict(report["dimension_unknown_reason"])
            if "verified_anchor" in unk_r:
                unk_r["review_claimed"] = unk_r.pop("verified_anchor")
            report["dimension_unknown_reason"] = unk_r
        for row in report["file_breakdown"]:
            row["coverage_lines"] = _remap(row["coverage_lines"], 0)
        return report
