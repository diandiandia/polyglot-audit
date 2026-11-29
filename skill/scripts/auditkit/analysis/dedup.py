"""Candidate fingerprinting and reversible deduplication suggestions.

Implements DSR-063 / SD-04 / REV-06:
- Computes stable fingerprints based on (issue, source.control, source_kind,
  sink_path, sink_symbol); ``source.path`` is excluded from the fingerprint
  itself and applied as a separate composite key so distinct sources are never
  merged.
- Explicitly prevents irreversible merging of candidates with distinct sources into the same sink.
- Retains original candidate records and provenance links.
- Merging is gated: propose_deduplication() only suggests; confirm_merge()
  executes and records who confirmed it, keeping the original candidate
  record for traceability.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN.md
# SWR-007  指纹只生成去重建议；保留原始记录与 source 区别，合并需确认且可回溯
#   绑定实现: DSR-063
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
from typing import Any, Dict, List, Tuple

from auditkit.contracts.errors import InvalidInputError, InvalidStateError
from auditkit.contracts.semantic_validator import (
    compute_finding_fingerprint,
    normalize_fingerprint_path,
    normalize_fingerprint_symbol,
)


def compute_fingerprint(candidate: Dict[str, Any]) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for candidate (`SWR21-019`).

    Covers strictly the 4-tuple `(issue_id, normalized_sink_path, normalized_sink_symbol, source_kind)`
    aligned with `contracts.semantic_validator.compute_finding_fingerprint`.
    ``source.path`` stays excluded from the digest and is preserved in `composite_key`
    so distinct source paths reaching the same sink are never irreversibly merged.
    """
    issue_id = str(candidate.get("issue") or candidate.get("issue_id") or "")
    source = candidate.get("source") or {}
    sink = candidate.get("sink") or {}

    src_kind = str(source.get("kind") or "")
    sink_path = str(sink.get("path") or "")
    sink_sym = str(sink.get("symbol") or "")

    return compute_finding_fingerprint(issue_id, sink_path, sink_sym, src_kind)


def build_fingerprint_record(candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Construct the structured 4-tuple fingerprint object matching `finding.schema.json`."""
    issue_id = str(candidate.get("issue") or candidate.get("issue_id") or "general").strip() or "general"
    source = candidate.get("source") or {}
    sink = candidate.get("sink") or {}
    src_kind = str(source.get("kind") or "").strip()
    norm_path = normalize_fingerprint_path(str(sink.get("path") or ""))
    norm_sym = normalize_fingerprint_symbol(str(sink.get("symbol") or ""))
    digest = compute_finding_fingerprint(issue_id, norm_path, norm_sym, src_kind)
    return {
        "algo": "sha256",
        "issue_id": issue_id,
        "normalized_sink_path": norm_path,
        "normalized_sink_symbol": norm_sym,
        "source_kind": src_kind,
        "digest": digest,
    }


class CandidateDeduplicator:
    """Clusters and provides reversible deduplication suggestions (`Dedup`, SWR21-019).

    Requirements: SWR-007(建议不自动合并) / DSR-063(合并可回溯), SWR21-019
    """

    @staticmethod
    def fingerprint(candidate: Dict[str, Any]) -> str:
        """Canonical SD §4.7 `Dedup.fingerprint(c)` wrapper returning 64-hex SHA-256."""
        return compute_fingerprint(candidate)

    def propose_deduplication(
        self,
        candidates: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Propose merges between duplicate candidates without executing them (DSR-063).

        No candidate is mutated and no merge is performed: the callers list is
        left untouched. Candidates with distinct source paths (same sink) are
        never proposed for merging. Each suggestion embeds a snapshot of the
        original duplicate candidate so a mistaken merge stays reversible.

        Returns: list of suggestions with status "proposed"

        Requirements: SWR-007(仅建议不执行) / DSR-063(异源同sink不合并)
        """
        seen_keys: Dict[str, Dict[str, Any]] = {}
        suggestions: List[Dict[str, Any]] = []

        for cand in candidates:
            fp = compute_fingerprint(cand)
            source_path = cand.get("source", {}).get("path", "")
            # Distinct sources for the same sink are never merged
            composite_key = f"{fp}:{source_path}"

            if composite_key in seen_keys:
                rep = seen_keys[composite_key]
                suggestions.append({
                    "schema_version": "2.1",
                    "suggestion_id": f"dedup-{len(suggestions) + 1:04d}",
                    "fingerprint": fp,
                    "merged_candidate_id": cand.get("candidate_id", ""),
                    "representative_id": rep.get("candidate_id", ""),
                    "reason": "Identical fingerprint and source origin",
                    "status": "proposed",
                    # Snapshot of the original candidate record so a mistaken
                    # merge can be traced back / rolled back.
                    "merged_candidate_snapshot": dict(cand),
                })
            else:
                seen_keys[composite_key] = cand

        return suggestions

    def confirm_merge(
        self,
        suggestion: Dict[str, Any],
        confirmed_by: str = "",
    ) -> Dict[str, Any]:
        """Execute a proposed merge after explicit confirmation (DSR-063).

        Records merged_candidate_id -> representative_id plus reason and
        confirmed_by, and retains the original candidate record (snapshot)
        inside the merge record so a mistaken merge is traceable and
        reversible. Only suggestions still in status "proposed" can be
        confirmed.

        Returns: merge record with status "confirmed"

        Requirements: SWR-007(确认后合并,留原记录) / DSR-063(误合并可回溯)
        """
        if not isinstance(suggestion, dict):
            raise InvalidInputError("suggestion must be a dict")
        if not confirmed_by or not str(confirmed_by).strip():
            raise InvalidInputError("confirm_merge requires a non-empty confirmed_by")
        status = suggestion.get("status")
        if status == "confirmed":
            raise InvalidStateError(
                f"Suggestion '{suggestion.get('suggestion_id', '')}' was already confirmed"
            )
        if status != "proposed":
            raise InvalidInputError(
                f"Only proposed suggestions can be confirmed, got status '{status}'"
            )

        suggestion["status"] = "confirmed"
        suggestion["confirmed_by"] = confirmed_by

        return {
            "schema_version": "2.1",
            "suggestion_id": suggestion.get("suggestion_id", ""),
            "merged_candidate_id": suggestion.get("merged_candidate_id", ""),
            "representative_id": suggestion.get("representative_id", ""),
            "reason": suggestion.get("reason", ""),
            "confirmed_by": confirmed_by,
            "status": "confirmed",
            # Original candidate record retained for traceability/rollback
            "original_candidate": suggestion.get("merged_candidate_snapshot", {}),
        }

    def deduplicate(
        self,
        candidates: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Group candidates by fingerprint while keeping distinct sources unmerged.

        Returns: (deduplicated_representatives, merge_history)

        Requirements: SWR-007(同源分组,异源保留) / DSR-063(来源可回溯,support)
        """
        seen_keys: Dict[str, Dict[str, Any]] = {}
        duplicates: List[Dict[str, Any]] = []

        for cand in candidates:
            fp = compute_fingerprint(cand)
            source_path = cand.get("source", {}).get("path", "")
            # Distinct sources for same sink are preserved separately
            composite_key = f"{fp}:{source_path}"

            if composite_key in seen_keys:
                rep = seen_keys[composite_key]
                # Reversibly append to provenance
                rep.setdefault("provenance", {}).setdefault("candidates", []).append(
                    cand.get("candidate_id", "")
                )
                duplicates.append({
                    "merged_candidate_id": cand.get("candidate_id"),
                    "representative_id": rep.get("candidate_id"),
                    "reason": "Identical fingerprint and source origin",
                })
            else:
                seen_keys[composite_key] = cand

        return list(seen_keys.values()), duplicates


Dedup = CandidateDeduplicator
