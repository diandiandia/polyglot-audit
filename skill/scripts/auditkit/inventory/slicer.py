"""Risk-based slicing, symbol-boundary chunking, coalescing, and deterministic planning (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.4 and SWR21-008, SWR21-009:
- Supports `exhaustive` and `tiered` coverage strategies.
- Target unit sweet spot `25k-40k` tokens (default `35k`), hard cap `min(window * 20%, 50k)`
  (fail-closed when `window * 20% < 20k`) with `window="unknown"` fallback to `35k`.
- Coalesces `sub-20k` deep-audit fragments and `T3` triage neighbors toward `>= 20k`; a residual
  pack that indivisible fragments cannot lift to 20k within the hard cap is explicitly marked.
- Splits oversized files on syntax symbol boundaries with `~40` line overlap and attaches
  symbol outlines; degrades honestly to `heuristic_regex` when symbols unavailable.
- Never plans units for binary files (`encoding == 'binary'` / `is_binary == True`).
- Emits units strictly matching `unit.schema.json` (`schema_version = "2.1"`).
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Dict, List, Optional, Tuple

from auditkit.inventory.boundaries import BoundaryScanner
from auditkit.inventory.languages import LanguageResolver
from auditkit.inventory.signals import (
    SignalScanner,
    build_syntax_index,
    extract_framework_anchors,
    scan_snapshot_files,
)

SWEET_SPOT_MAX_TOKENS = 40_000
DEFAULT_TARGET_TOKENS = 35_000
MIN_BATCH_TOKENS = 20_000
HARD_MAX_CAP_TOKENS = 50_000
DEFAULT_OVERLAP_LINES = 40

SURFACE_WEIGHTS: Dict[str, float] = {
    "remote": 40.0,
    "local": 20.0,
    "internal": 10.0,
    "unknown": 5.0,
}

TIER_WEIGHTS: Dict[str, float] = {
    "T1": 100.0,
    "T2": 60.0,
    "T3": 30.0,
    "T4": 5.0,
}


def compute_unit_hard_cap(context_window_tokens: Optional[int]) -> Tuple[int, str]:
    """Compute hard token limit `min(window * 20%, 50k)`; fail-closed when window * 20% < 20k.

    SD §3.3 一/3 (adjudicated): the ≥20k unit-granularity floor outranks the
    window-percentage cap — a host whose window×20% cannot fit one minimum unit
    is rejected instead of silently emitting sub-granularity micro-tasks.
    """
    if isinstance(context_window_tokens, int) and context_window_tokens > 0:
        window_share = int(context_window_tokens * 0.2)
        if window_share < MIN_BATCH_TOKENS:
            from auditkit.contracts.errors import InvalidInputError

            raise InvalidInputError(
                f"host context window {context_window_tokens} tokens yields a 20% budget of "
                f"{window_share} tokens, below the {MIN_BATCH_TOKENS}-token minimum unit "
                "granularity; run on a larger-window host (fail-closed, SD §3.3 一/3)"
            )
        return min(window_share, HARD_MAX_CAP_TOKENS), "known"
    return DEFAULT_TARGET_TOKENS, "unknown"


def estimate_tokens(bytes_count: int, line_count: int) -> int:
    """Estimate conservative token count for source payload (~4 bytes/token, min 1 token/nonempty line)."""
    if bytes_count <= 0 and line_count <= 0:
        return 0
    return max(1, max(bytes_count // 4, line_count * 6))


def calculate_risk_tier(signal_hits: List[Dict[str, Any]], has_boundary: bool) -> Tuple[str, List[str]]:
    """Determine risk tier T1..T4 and explanatory risk factors."""
    factors: List[str] = []
    has_sink = any(s.get("kind") == "sink" for s in signal_hits)
    has_source = any(s.get("kind") == "source" for s in signal_hits)
    high_strength_count = sum(1 for s in signal_hits if s.get("strength", 0) >= 3)

    if has_boundary:
        factors.append("Cross-language boundary detected")
    if has_source and has_sink:
        factors.append("Contains both source and sink signals")
    if high_strength_count > 0:
        factors.append(f"{high_strength_count} high-severity (strength 3) signals")

    if (has_source and has_sink) or has_boundary or high_strength_count >= 2:
        return "T1", factors or ["High risk density"]
    if has_source or has_sink:
        factors.append("Contains unverified source or sink")
        return "T2", factors
    if signal_hits:
        factors.append(f"{len(signal_hits)} low-priority signals")
        return "T3", factors
    return "T4", ["No security signals identified"]


def slice_file_ranges(
    line_count: int,
    chunk_size: int = 400,
    overlap: int = DEFAULT_OVERLAP_LINES,
) -> List[Tuple[int, int]]:
    """Generate 1-based closed line intervals covering `1..line_count` completely with overlap."""
    if line_count <= 0:
        return []
    if line_count <= chunk_size:
        return [(1, line_count)]

    ranges: List[Tuple[int, int]] = []
    start = 1
    while start <= line_count:
        end = min(start + chunk_size - 1, line_count)
        ranges.append((start, end))
        if end >= line_count:
            break
        start = max(end - overlap + 1, start + 1)
    return ranges


def slice_file_by_symbols_or_window(
    path: str,
    line_count: int,
    bytes_count: int,
    symbols: List[Dict[str, Any]],
    *,
    hard_cap_tokens: int = DEFAULT_TARGET_TOKENS,
    overlap_lines: int = DEFAULT_OVERLAP_LINES,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Chunk an oversized file cleanly along symbol boundaries (falling back to fixed window if needed).

    Returns `(chunks, fell_back_to_heuristic)` where each chunk has
    `{line_start, line_end, estimated_tokens, overlap_lines, symbol_outline, batch_kind}`.
    Guarantees the union of `[line_start, line_end]` covers `1..line_count` completely.
    """
    if line_count <= 0:
        return [], False

    total_est = estimate_tokens(bytes_count, line_count)
    if total_est <= hard_cap_tokens:
        return [
            {
                "path": path,
                "line_start": 1,
                "line_end": line_count,
                "estimated_tokens": total_est,
                "overlap_lines": 0,
                "symbol_outline": list(symbols[:64]),
                "batch_kind": "standard",
            }
        ], False

    avg_tokens_per_line = max(1.0, float(total_est) / float(line_count))
    max_lines_per_chunk = max(50, int(hard_cap_tokens / avg_tokens_per_line))

    if not symbols:
        raw_intervals = slice_file_ranges(line_count, chunk_size=max_lines_per_chunk, overlap=overlap_lines)
        chunks = [
            {
                "path": path,
                "line_start": rs,
                "line_end": re_,
                "estimated_tokens": max(1, int((re_ - rs + 1) * avg_tokens_per_line)),
                "overlap_lines": overlap_lines if idx > 0 else 0,
                "symbol_outline": [],
                "batch_kind": "symbol_chunked",
            }
            for idx, (rs, re_) in enumerate(raw_intervals)
        ]
        return chunks, True

    # Partition using parsed symbols so boundaries prefer complete functions/classes
    sorted_syms = sorted(symbols, key=lambda s: (int(s["line_start"]), int(s["line_end"])))
    chunks: List[Dict[str, Any]] = []
    cur_start = 1
    while cur_start <= line_count:
        target_end = min(line_count, cur_start + max_lines_per_chunk - 1)
        if target_end < line_count:
            # Snap chunk end to the latest symbol boundary inside [cur_start + 10, target_end]
            best_sym_end = None
            for s in sorted_syms:
                s_end = int(s["line_end"])
                if cur_start + 10 <= s_end <= target_end:
                    best_sym_end = s_end
            if best_sym_end is not None:
                target_end = best_sym_end

        chunk_syms = [
            s
            for s in sorted_syms
            if int(s["line_end"]) >= cur_start and int(s["line_start"]) <= target_end
        ]
        chunks.append(
            {
                "path": path,
                "line_start": cur_start,
                "line_end": target_end,
                "estimated_tokens": max(1, int((target_end - cur_start + 1) * avg_tokens_per_line)),
                "overlap_lines": overlap_lines if cur_start > 1 else 0,
                "symbol_outline": chunk_syms[:64],
                "batch_kind": "symbol_chunked",
            }
        )
        if target_end >= line_count:
            break
        cur_start = max(cur_start + 1, target_end - overlap_lines + 1)

    return chunks, False


def _merged_language_mix(group: List[Dict[str, Any]]) -> List[str]:
    """Union member languages, recursing into sub-pack language_mix fields."""
    langs: set = set()
    for u in group:
        langs.add(str(u.get("language", "")))
        langs.update(str(x) for x in (u.get("language_mix") or []))
    langs.discard("")
    return sorted(langs)


class UnitPlanner:
    """Plans deterministic v2.1 units from manifest, syntax index, signals, boundaries, and strategy."""

    def __init__(
        self,
        snapshot_id: str,
        strategy: str = "exhaustive",
        *,
        context_window_tokens: Optional[int] = None,
    ) -> None:
        self.snapshot_id = snapshot_id
        if strategy not in ("exhaustive", "tiered"):
            raise ValueError(f"Unsupported coverage strategy: {strategy!r}; expected 'exhaustive' or 'tiered'")
        self.strategy = strategy
        self.context_window_tokens = context_window_tokens
        self.hard_cap_tokens, self.context_window_status = compute_unit_hard_cap(context_window_tokens)
        self.binary_files_skipped = 0

    @staticmethod
    def _is_test_path(path: str) -> bool:
        import re as _re

        parts = path.replace("\\", "/").split("/")
        for seg in parts[:-1]:
            if seg.lower() in ("test", "tests", "spec", "specs", "__tests__"):
                return True
        basename = parts[-1] if parts else ""
        return bool(
            _re.match(r"^test[-_.]", basename)
            or _re.search(r"[-_.](?:test|spec)\.[A-Za-z]", basename)
            or basename.endswith("_test.go")
        )

    @staticmethod
    def _derive_surface_class(hits: List[Dict[str, Any]]) -> str:
        signal_ids = {h.get("signal_id", "") for h in hits}
        source_hits = [h for h in hits if h.get("kind") == "source"]
        if any(sid in signal_ids for sid in ("src_http_input", "guard_csrf")) or any(
            "http" in sid or "grpc" in sid or "ws" in sid or "route" in sid for sid in signal_ids
        ):
            return "remote"
        if any(sid in signal_ids for sid in ("src_cli_env", "src_file_read", "boundary_subprocess")) or any(
            "cli" in sid or "env" in sid or "file" in sid for sid in signal_ids
        ):
            return "local"
        if source_hits or any("boundary" in sid for sid in signal_ids):
            return "internal"
        return "internal"

    @staticmethod
    def _compute_priority(tier: str, surface: str, signal_count: int, has_boundary: bool) -> float:
        base = TIER_WEIGHTS.get(tier, 5.0) + SURFACE_WEIGHTS.get(surface, 5.0)
        return round(base + min(signal_count, 20) * 1.5 + (15.0 if has_boundary else 0.0), 2)

    def create_units(
        self,
        files: List[Dict[str, Any]],
        file_signals: Dict[str, List[Dict[str, Any]]],
        boundaries: List[Dict[str, Any]],
        *,
        syntax_file_index: Optional[Dict[str, Dict[str, Any]]] = None,
        coalesce: bool = True,
    ) -> List[Dict[str, Any]]:
        """Create schema-validated v2.1 units sorted deterministically by priority_score."""
        boundary_files = {b["path"] for b in boundaries if isinstance(b, dict) and b.get("path")}
        self.binary_files_skipped = 0
        raw_units: List[Dict[str, Any]] = []
        syntax_idx = syntax_file_index or {}
        self.cross_language_clusters = self._build_cross_language_clusters(boundaries, files)

        for f in sorted(files, key=lambda x: str(x.get("path", ""))):
            path = str(f["path"])
            if f.get("encoding") == "binary" or f.get("is_binary"):
                self.binary_files_skipped += 1
                continue

            line_count = int(f.get("line_count", 0))
            bytes_count = int(f.get("bytes", 0))
            if line_count <= 0:
                continue

            lang = str(f.get("language", "unknown"))
            comp = str(f.get("component", "default"))
            signals = file_signals.get(path, [])
            has_b = path in boundary_files
            tier, factors = calculate_risk_tier(signals, has_b)
            if tier == "T1" and self._is_test_path(path):
                tier = "T2"
                factors.append("Test file capped from T1 to T2")

            surface_class = self._derive_surface_class(signals)
            syn = syntax_idx.get(path, {})
            symbols = list(syn.get("symbols") or [])
            fidelity = str(syn.get("fidelity") or ("ast_exact" if lang.lower() == "python" else "heuristic_regex"))

            chunks, fell_back = slice_file_by_symbols_or_window(
                path,
                line_count,
                bytes_count,
                symbols,
                hard_cap_tokens=self.hard_cap_tokens,
                overlap_lines=DEFAULT_OVERLAP_LINES,
            )
            if fell_back:
                fidelity = "heuristic_regex"
                factors = factors + ["Fallback to fixed-window heuristic_regex chunking"]

            for ch in chunks:
                uid_hash = hashlib.sha256(
                    f"{path}:{ch['line_start']}:{ch['line_end']}:{self.strategy}".encode("utf-8")
                ).hexdigest()[:8]
                unit_id = f"unit-{uid_hash}"
                est_tok = int(ch["estimated_tokens"])

                if self.strategy == "tiered" and tier == "T4":
                    disposition = "inventory_only"
                elif self.strategy == "tiered" and tier == "T3":
                    disposition = "triage_batch"
                else:
                    disposition = "deep_audit"

                prio = self._compute_priority(tier, surface_class, len(signals), has_b)
                unit_obj: Dict[str, Any] = {
                    "schema_version": "2.1",
                    "unit_id": unit_id,
                    "snapshot_id": self.snapshot_id,
                    "component": comp,
                    "language": lang,
                    "ranges": [
                        {
                            "path": path,
                            "line_start": ch["line_start"],
                            "line_end": ch["line_end"],
                        }
                    ],
                    "risk_factors": factors + [f"Tier: {tier}"],
                    "tier": tier,
                    "disposition": disposition,
                    "fidelity": fidelity,
                    "estimated_tokens": est_tok,
                    "surface_class": surface_class,
                    "batch_kind": ch["batch_kind"],
                    "source_units": [unit_id],
                    "overlap_lines": ch["overlap_lines"],
                    "symbol_outline": ch["symbol_outline"],
                    "priority_score": prio,
                }
                raw_units.append(unit_obj)

        if not coalesce or not raw_units:
            raw_units.sort(key=lambda u: (-float(u["priority_score"]), u["unit_id"]))
            return raw_units

        planned = self._coalesce_units(raw_units)
        planned.sort(key=lambda u: (-float(u["priority_score"]), u["unit_id"]))
        return planned

    def _build_cross_language_clusters(self, boundaries: List[Dict[str, Any]], files: List[Dict[str, Any]]) -> Dict[str, str]:
        """Union-find cross-language FFI pairs into merge clusters (SDR21-024 尽量同单元).

        A boundary whose declaration side and matched implementation side are
        DIFFERENT languages binds the two files: their sub-20k units coalesce
        into one pack so the binding pair is reviewed together (best effort --
        same-language packing semantics are unchanged).
        """
        file_lang: Dict[str, str] = {}
        for f in files:
            file_lang[str(f.get("path", ""))] = str(f.get("language", "unknown"))
        parent: Dict[str, str] = {}

        def find(x: str) -> str:
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

        for b in boundaries or []:
            if not isinstance(b, dict):
                continue
            decl = str(b.get("path") or "")
            impl = str(b.get("matched_implementation") or "")
            if not decl or not impl or decl == impl:
                continue
            if impl not in file_lang:
                continue  # unmatched boundary stays an honest gap, not a guess
            if file_lang.get(decl, "unknown").lower() == file_lang.get(impl, "unknown").lower():
                continue
            union(decl, impl)

        clusters: Dict[str, str] = {}
        by_root: Dict[str, List[str]] = {}
        for path in parent:
            by_root.setdefault(find(path), []).append(path)
        for members in by_root.values():
            if len(members) < 2:
                continue
            key = f"xlang:{min(members)}"
            for m in members:
                clusters[m] = key
        return clusters

    def _coalesce_bucket_key(self, u: Dict[str, Any]) -> Tuple[str, str]:
        """Bucket key for coalescing: cross-language cluster first, else (component, language)."""
        for rng in u.get("ranges") or []:
            cluster = self.cross_language_clusters.get(str(rng.get("path", "")))
            if cluster:
                return ("xlang", cluster)
        return (str(u.get("component", "default")), str(u.get("language", "unknown")))

    def _coalesce_units(self, raw_units: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Coalesce sub-20k deep-audit units and tiered T3 triage units into sweet-spot packs."""
        keep_direct: List[Dict[str, Any]] = []
        deep_small_buckets: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        t3_buckets: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

        for u in raw_units:
            disp = u["disposition"]
            if disp == "inventory_only":
                keep_direct.append(u)
            elif disp == "triage_batch":
                key = self._coalesce_bucket_key(u)
                t3_buckets.setdefault(key, []).append(u)
            else:
                if u["estimated_tokens"] >= MIN_BATCH_TOKENS or u["batch_kind"] == "symbol_chunked":
                    keep_direct.append(u)
                else:
                    key = self._coalesce_bucket_key(u)
                    deep_small_buckets.setdefault(key, []).append(u)

        merged: List[Dict[str, Any]] = list(keep_direct)
        deep_packed = self._pack_group_map(
            deep_small_buckets, batch_kind="sub20k_merged", min_pack=MIN_BATCH_TOKENS
        )
        t3_packed = self._pack_group_map(
            t3_buckets, batch_kind="t3_batch", min_pack=MIN_BATCH_TOKENS
        )
        merged.extend(self._sweep_under_threshold(deep_packed, batch_kind="sub20k_merged"))
        merged.extend(self._sweep_under_threshold(t3_packed, batch_kind="t3_batch"))
        return merged

    def _sweep_under_threshold(self, units: List[Dict[str, Any]], *, batch_kind: str) -> List[Dict[str, Any]]:
        """Merge leftover sub-20k groups (first same-language, then cross-component) to avoid micro-tasks."""
        ready: List[Dict[str, Any]] = []
        small: List[Dict[str, Any]] = []
        for u in units:
            if int(u["estimated_tokens"]) >= MIN_BATCH_TOKENS:
                ready.append(u)
            else:
                small.append(u)
        if not small:
            return ready

        # First try coalescing within the same language across components
        by_lang: Dict[str, List[Dict[str, Any]]] = {}
        for u in small:
            by_lang.setdefault(str(u["language"]), []).append(u)

        leftover: List[Dict[str, Any]] = []
        for _lang, items in sorted(by_lang.items()):
            cur: List[Dict[str, Any]] = []
            cur_tok = 0
            for u in items:
                ut = int(u["estimated_tokens"])
                if cur and cur_tok + ut > self.hard_cap_tokens:
                    m = self._merge_unit_group(cur, batch_kind)
                    if m["estimated_tokens"] >= MIN_BATCH_TOKENS:
                        ready.append(m)
                    else:
                        leftover.append(m)
                    cur, cur_tok = [u], ut
                else:
                    cur.append(u)
                    cur_tok += ut
            if cur:
                m = self._merge_unit_group(cur, batch_kind)
                if m["estimated_tokens"] >= MIN_BATCH_TOKENS:
                    ready.append(m)
                else:
                    leftover.append(m)

        # Final sweep across remaining tiny heterogeneous fragments so fragmented repos hit >=20k
        if leftover:
            groups: List[List[Dict[str, Any]]] = []
            cur = []
            cur_tok = 0
            for u in sorted(leftover, key=lambda x: (-float(x["priority_score"]), x["unit_id"])):
                ut = int(u["estimated_tokens"])
                if cur and cur_tok + ut > self.hard_cap_tokens:
                    groups.append(cur)
                    cur, cur_tok = [u], ut
                else:
                    cur.append(u)
                    cur_tok += ut
            if cur:
                groups.append(cur)
            if len(groups) == 1 and ready:
                # Rebalance a single sub-20k leftover pack against the last ready pack if compatible.
                last_ready = ready[-1]
                last_tok = int(last_ready.get("estimated_tokens", 0))
                tail_tok = sum(int(u["estimated_tokens"]) for u in groups[0])
                if tail_tok < MIN_BATCH_TOKENS and last_tok + tail_tok <= self.hard_cap_tokens:
                    last_ranges = list(last_ready.get("ranges") or [])
                    merged_members = list(groups[0])
                    last_ready["ranges"] = last_ranges + [
                        r for u in merged_members for r in (u.get("ranges") or [])
                    ]
                    last_ready["estimated_tokens"] = last_tok + tail_tok
                    last_ready["file_count"] = len({r.get("path") for r in last_ready["ranges"] if isinstance(r, dict)})
                    groups = []
            else:
                self._rebalance_tail_group(groups)
            for g in groups:
                ready.append(self._mark_under_minimum(self._merge_unit_group(g, batch_kind)))
        return ready

    def _rebalance_tail_group(self, groups: List[List[Dict[str, Any]]]) -> None:
        """Lift a sub-20k tail pack by merging it into, or repartitioning it with, the previous pack.

        Repartition is a deterministic two-way largest-first split of the last two packs, accepted
        only when both halves land in `[20k, hard cap]`; fragments are indivisible, so a residual
        below 20k can remain (it is then marked by `_mark_under_minimum`).
        """
        if len(groups) < 2:
            return

        def _tok(g: List[Dict[str, Any]]) -> int:
            return sum(int(u["estimated_tokens"]) for u in g)

        prev, tail = groups[-2], groups[-1]
        if _tok(tail) >= MIN_BATCH_TOKENS:
            return
        if _tok(prev) + _tok(tail) <= self.hard_cap_tokens:
            groups[-2:] = [prev + tail]
            return
        halves: List[List[Dict[str, Any]]] = [[], []]
        for u in sorted(prev + tail, key=lambda x: (-int(x["estimated_tokens"]), x["unit_id"])):
            halves[0 if _tok(halves[0]) <= _tok(halves[1]) else 1].append(u)
        if all(MIN_BATCH_TOKENS <= _tok(h) <= self.hard_cap_tokens for h in halves):
            prio = lambda x: (-float(x["priority_score"]), x["unit_id"])  # noqa: E731
            groups[-2:] = [sorted(halves[0], key=prio), sorted(halves[1], key=prio)]

    @staticmethod
    def _mark_under_minimum(unit: Dict[str, Any]) -> Dict[str, Any]:
        """Record an explicit trace on a coalesced pack that still falls below the 20k floor."""
        if int(unit["estimated_tokens"]) >= MIN_BATCH_TOKENS:
            return unit
        marked = dict(unit)
        note = (
            f"Below {MIN_BATCH_TOKENS}-token granularity floor: remaining plan-scope fragments "
            "cannot be coalesced further within the hard cap"
        )
        factors = [rf for rf in (unit.get("risk_factors") or []) if rf != note]
        marked["risk_factors"] = (factors[:19] + [note])
        return marked

    def _pack_group_map(
        self,
        groups: Dict[Tuple[str, str], List[Dict[str, Any]]],
        *,
        batch_kind: str,
        min_pack: int,
    ) -> List[Dict[str, Any]]:
        packed: List[Dict[str, Any]] = []
        target_cap = min(self.hard_cap_tokens, SWEET_SPOT_MAX_TOKENS)
        for (_comp, _lang), items in sorted(groups.items()):
            items_sorted = sorted(items, key=lambda u: (-float(u["priority_score"]), u["unit_id"]))
            cur_group: List[Dict[str, Any]] = []
            cur_tokens = 0
            for u in items_sorted:
                u_tok = int(u["estimated_tokens"])
                if cur_group and cur_tokens + u_tok > target_cap and cur_tokens >= min_pack:
                    packed.append(self._merge_unit_group(cur_group, batch_kind))
                    cur_group = [u]
                    cur_tokens = u_tok
                elif cur_group and cur_tokens + u_tok > self.hard_cap_tokens:
                    packed.append(self._merge_unit_group(cur_group, batch_kind))
                    cur_group = [u]
                    cur_tokens = u_tok
                else:
                    cur_group.append(u)
                    cur_tokens += u_tok
            if cur_group:
                packed.append(self._merge_unit_group(cur_group, batch_kind))
        return packed

    def _merge_unit_group(self, group: List[Dict[str, Any]], batch_kind: str) -> Dict[str, Any]:
        if len(group) == 1:
            return group[0]
        first = group[0]
        source_ids: List[str] = []
        for u in group:
            for sid in u.get("source_units") or [u["unit_id"]]:
                if sid not in source_ids:
                    source_ids.append(sid)
        uid_hash = hashlib.sha256("|".join(source_ids).encode("utf-8")).hexdigest()[:8]
        all_ranges: List[Dict[str, Any]] = []
        all_factors: List[str] = []
        all_outline: List[Dict[str, Any]] = []
        tier_rank = {"T1": 0, "T2": 1, "T3": 2, "T4": 3}
        fid_rank = {"heuristic_regex": 0, "tool_assisted": 1, "ast_exact": 2}
        surf_rank = {"remote": 0, "local": 1, "internal": 2, "unknown": 3}

        best_tier = min((u["tier"] for u in group), key=lambda t: tier_rank.get(t, 9))
        worst_fid = min((u["fidelity"] for u in group), key=lambda f: fid_rank.get(f, 0))
        highest_surf = min((u.get("surface_class", "unknown") for u in group), key=lambda s: surf_rank.get(s, 9))

        for u in group:
            all_ranges.extend(u["ranges"])
            for rf in u["risk_factors"]:
                if rf not in all_factors:
                    all_factors.append(rf)
            all_outline.extend(u.get("symbol_outline") or [])

        return {
            "schema_version": "2.1",
            "unit_id": f"unit-{uid_hash}",
            "snapshot_id": self.snapshot_id,
            "component": first["component"],
            # Dominant language drives knowledge-index resolution downstream;
            # heterogeneity is recorded separately, aggregating the language_mix
            # of sub-packs so nested merges never lose a member language.
            "language": first["language"],
            "language_mix": sorted(_merged_language_mix(group)),
            "ranges": all_ranges,
            "risk_factors": all_factors[:20],
            "tier": best_tier,
            "disposition": first["disposition"],
            "fidelity": worst_fid,
            "estimated_tokens": sum(int(u["estimated_tokens"]) for u in group),
            "surface_class": highest_surf,
            "batch_kind": batch_kind,
            "source_units": source_ids,
            "overlap_lines": max(int(u.get("overlap_lines", 0)) for u in group),
            "symbol_outline": all_outline[:128],
            "priority_score": max(float(u["priority_score"]) for u in group),
        }


def _filter_files_by_scope(files: List[Dict[str, Any]], scope: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Apply RunConfig `scope` (`include`/`exclude`/`languages`) on top of a frozen snapshot manifest.

    Enables `prepare --snapshot-from <prior-run>` partition runs to reuse a full-repo
    snapshot while narrowing `plan_scoped_total` and unit creation to the configured scope.
    """
    if not isinstance(scope, dict) or not scope:
        return list(files)
    from auditkit.inventory.rules import ExclusionRules, _glob_matches

    raw_includes = scope.get("include")
    includes = [str(p) for p in raw_includes] if isinstance(raw_includes, list) else []
    include_active = bool(includes) and includes != ExclusionRules.UNIVERSAL_INCLUDE

    raw_excludes = scope.get("exclude")
    excludes = [str(p) for p in raw_excludes] if isinstance(raw_excludes, list) else []

    raw_langs = scope.get("languages")
    allowed_langs = (
        {str(lang).strip().lower() for lang in raw_langs if str(lang).strip()}
        if isinstance(raw_langs, list) and raw_langs
        else set()
    )

    if not include_active and not excludes and not allowed_langs:
        return list(files)

    filtered: List[Dict[str, Any]] = []
    for entry in files:
        if not isinstance(entry, dict):
            continue
        relpath = str(entry.get("path") or "")
        if not relpath:
            continue
        if excludes and any(_glob_matches(relpath, pat) for pat in excludes):
            continue
        if include_active and not any(_glob_matches(relpath, pat) for pat in includes):
            continue
        if allowed_langs:
            lang_val = str(entry.get("language") or "unknown").strip().lower()
            if lang_val not in allowed_langs:
                continue
        filtered.append(entry)
    return filtered


def plan_run(
    manifest: Any,
    probe_caps: Optional[Dict[str, Any]],
    knowledge: Any,
    strategy: str = "exhaustive",
    scope: Optional[Dict[str, Any]] = None,
    buckets: Optional[Dict[str, Any]] = None,
    *,
    snapshot_root: Optional[str] = None,
    context_window_tokens: Optional[int] = None,
    tool_executor: Optional[Callable[[str, List[str]], List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Build full S0 plan: platform matrix, 3-tier syntax index, CallGraph, units, and denominators."""
    manifest_dict = manifest.to_dict() if hasattr(manifest, "to_dict") else dict(manifest)
    snapshot_id = str(manifest_dict["snapshot_id"])
    all_manifest_files = list(manifest_dict.get("files") or [])
    files = _filter_files_by_scope(all_manifest_files, scope)
    non_binary = [f for f in files if not f.get("is_binary") and f.get("encoding") != "binary"]
    scoped_manifest_dict = dict(manifest_dict, files=files)

    # 1. Conditional platform matrix resolved over the FULL snapshot BEFORE scope
    # filtering so out-of-scope build files (e.g. pom.xml, Package.swift) remain visible.
    platform_matrix = LanguageResolver().resolve(manifest_dict, snapshot_root=snapshot_root)

    # 2. Three-tier syntax index + CallGraph + S0 framework anchors
    syntax_idx: Dict[str, Dict[str, Any]] = {}
    call_graph_dict: Dict[str, Any] = {"edges": {}, "symbols_by_file": {}}
    parse_fidelity_matrix: Dict[str, Dict[str, Any]] = {}
    framework_anchors: List[Dict[str, Any]] = []

    if snapshot_root:
        syn_res = build_syntax_index(
            scoped_manifest_dict,
            snapshot_root,
            probe_caps=probe_caps,
            tool_executor=tool_executor,
            platform_matrix=platform_matrix,
        )
        syntax_idx = syn_res["file_index"]
        call_graph_dict = syn_res["call_graph"].to_dict()
        parse_fidelity_matrix = syn_res["parse_fidelity_matrix"]
        framework_anchors = extract_framework_anchors(scoped_manifest_dict, snapshot_root)

    # 3. Signal scan (binary files skipped strictly)
    knowledge_root = getattr(knowledge, "knowledge_root", knowledge) if knowledge is not None else None
    extension_roots = (
        knowledge.active_extension_roots() if hasattr(knowledge, "active_extension_roots") else []
    )
    scanner = SignalScanner(knowledge_dir=knowledge_root, extension_dirs=extension_roots)
    if snapshot_root:
        scan_out = scan_snapshot_files(scanner, files, snapshot_root)
        file_signals = scan_out["file_signals"]
        scan_gaps = scan_out["gaps"]
        scan_overflows = list(scan_out.get("overflows") or [])
    else:
        file_signals = {f["path"]: [] for f in non_binary}
        scan_gaps = []
        scan_overflows = []
    language_load_errors = dict(getattr(scanner, "language_load_errors", {}) or {})
    language_hit_cap_counts = dict(getattr(scanner, "language_hit_cap_counts", {}) or {})

    # 4. Cross-language boundaries
    boundary_scanner = BoundaryScanner()
    boundaries: List[Dict[str, Any]] = []
    if snapshot_root:
        for mf in non_binary:
            p = str(mf["path"])
            try:
                with open(f"{snapshot_root}/{p}", "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
                boundaries.extend(boundary_scanner.scan_file(p, lines, str(mf.get("language", "unknown"))))
            except OSError:
                continue
        # DSR-055: strict declaration/implementation matching BEFORE planning --
        # matched pairs feed cross-language coalescing (SDR21-024/STR21-013);
        # unmatched entries keep is_gap=True as explicit coverage gaps.
        if boundaries:
            boundaries = boundary_scanner.match_boundaries(
                boundaries, [str(mf["path"]) for mf in non_binary]
            )

    # 5. Deterministic UnitPlanner
    planner = UnitPlanner(
        snapshot_id=snapshot_id,
        strategy=strategy,
        context_window_tokens=context_window_tokens,
    )
    units = planner.create_units(
        files,
        file_signals,
        boundaries,
        syntax_file_index=syntax_idx,
        coalesce=True,
    )

    denoms = manifest_dict.get("denominators") or {}
    snapshot_total = int(denoms.get("snapshot_total", len(all_manifest_files)))
    plan_scoped_total = len(non_binary)
    # SDR21-001: planned units are produced contract payloads -- every unit
    # MUST pass the authoritative unit schema before the plan is published
    # (no dead contract: a malformed unit fails prepare, never dispatch).
    from auditkit.contracts.schema_validator import SchemaValidator, load_schema
    from auditkit.contracts.errors import ValidationRejected

    _unit_validator = SchemaValidator(load_schema("unit"))
    for _u in units:
        _viol = _unit_validator.validate(_u)
        if _viol:
            raise ValidationRejected(
                f"unit '{_u.get('unit_id', '?')}' rejected by unit.schema.json: "
                + "; ".join(str(v) for v in _viol[:3]),
                violations=_viol,
            )

    return {
        "schema_version": "2.1",
        "snapshot_id": snapshot_id,
        "coverage_strategy": planner.strategy,
        "context_window_status": planner.context_window_status,
        "hard_cap_tokens": planner.hard_cap_tokens,
        "platform_matrix": platform_matrix,
        "parse_fidelity_matrix": parse_fidelity_matrix,
        "framework_anchors": framework_anchors,
        "call_graph": call_graph_dict,
        "boundaries": boundaries,
        "scan_gaps": scan_gaps,
        "scan_overflows": scan_overflows,
        "language_load_errors": language_load_errors,
        "language_hit_cap_counts": language_hit_cap_counts,
        "units": units,
        "denominators": {
            "snapshot_total": snapshot_total,
            "plan_scoped_total": plan_scoped_total,
            "planned_units_original": len(units),
            "deep_audit_units": sum(1 for u in units if u["disposition"] == "deep_audit"),
            "triage_batch_units": sum(1 for u in units if u["disposition"] == "triage_batch"),
            "inventory_only_units": sum(1 for u in units if u["disposition"] == "inventory_only"),
        },
        "scope": dict(scope or {}),
        "budgets": dict(buckets or {}),
    }
