"""Guard baseline extraction and management.

Implements SWR21-018 / SDR21-025 (SD §3.3 三/1, SWD §4.7):
- Records guards with id, status (observed, not_found, unknown), mechanism, anchors, applicability, exceptions.
- Ensures registered guards do not grant automatic blanket exemptions.
- Validates that observed guards have verifiable anchors.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2 (SWR21-018)
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.7 / SYSTEM_DESIGN_V2_1.md §3.3 三/1
# SWR21-018  守卫/例外/未知三态保留；未经抽样证伪核验不得单独用于 S2 放行
# 状态以统一测试结论为准；未实测能力保持 unknown。
#

from __future__ import annotations
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import InvalidInputError


class GuardRecord:
    """Represents an environment defense or input sanitizer.

    Requirements: SWR-006(守卫三态保留) / DSR-024(条件化记录)
    """

    def __init__(
        self,
        guard_id: str,
        status: str,  # observed, not_found, unknown
        mechanism: str,
        anchors: Optional[List[Dict[str, Any]]] = None,
        applicability: str = "",
        exceptions: Optional[List[str]] = None,
        falsified_verified: bool = False,
    ) -> None:
        """Store guard fields verbatim; status must stay three-state.

        Requirements: SWR-006(observed/not_found/unknown) / DSR-024(support)
        """
        self.guard_id = guard_id
        self.status = status
        self.mechanism = mechanism
        self.anchors = anchors or []
        self.applicability = applicability
        self.exceptions = exceptions or []
        self.falsified_verified = bool(falsified_verified)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the guard record without dropping status or exceptions.

        Requirements: SWR-006(support) / DSR-024(support)
        """
        return {
            "schema_version": "2.1",
            "guard_id": self.guard_id,
            "status": self.status,
            "mechanism": self.mechanism,
            "anchors": self.anchors,
            "applicability": self.applicability,
            "exceptions": self.exceptions,
            "falsified_verified": self.falsified_verified,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> GuardRecord:
        """Rebuild a guard record from its serialized form.

        Requirements: SWR-006(support) / DSR-024(support)
        """
        return cls(
            guard_id=data["guard_id"],
            status=data["status"],
            mechanism=data["mechanism"],
            anchors=data.get("anchors", []),
            applicability=data.get("applicability", ""),
            exceptions=data.get("exceptions", []),
            falsified_verified=bool(data.get("falsified_verified", False)),
        )


class GuardManager:
    """Manages collection of guards in a run.

    Requirements: SWR-006(守卫基线) / DSR-024(收集与呈现)
    """

    def __init__(self) -> None:
        """Hold guards by id; no exemption state is derived here.

        Requirements: SWR-006(support) / DSR-024(support)
        """
        self.guards: Dict[str, GuardRecord] = {}

    def add_guard(self, guard: GuardRecord) -> None:
        """Register a guard record; registration grants no exemption by itself.

        Requirements: SWR-006(注册不即豁免) / DSR-024(support)
        """
        self.guards[guard.guard_id] = guard

    def get_summary(self) -> List[Dict[str, Any]]:
        """Return all guard records serialized for downstream consumers.

        Requirements: SWR-006(support) / DSR-024(support)
        """
        return [g.to_dict() for g in self.guards.values()]

    def render_prompt_summary(self) -> str:
        """Render concise guard summary for prompt packet.

        Requirements: SWR-006(守卫摘要进提示包) / DSR-024(support)
        """
        if not self.guards:
            return "No environment guards established yet."

        lines = ["Environment Defense Baseline:"]
        for g in list(self.guards.values())[:8]:
            anchors_str = f" ({len(g.anchors)} anchors)" if g.anchors else ""
            lines.append(f"- [{g.status.upper()}] {g.guard_id}: {g.mechanism}{anchors_str}")
            if g.exceptions:
                lines.append(f"  Exceptions: {', '.join(g.exceptions)}")

        return "\n".join(lines)

    def sample_falsify(
        self,
        guards: Optional[List[Any]] = None,
        *,
        snapshot_id: str = "default",
        entrypoints: Optional[List[Dict[str, Any]]] = None,
        max_samples_per_guard: int = 3,
    ) -> List[Dict[str, Any]]:
        """Generate S1 falsification sampling tasks for claimed/global guards (`SWR21-018`, `SD §4.7`).

        For every claimed guard (default: all registered `observed` / `unknown` guards),
        emits edge-entry / non-allowlisted / bypass verification tasks so unproven
        guards can never silently suppress S2 hunting.
        """
        source_guards = guards if guards is not None else list(self.guards.values())
        return sample_falsify(
            source_guards,
            snapshot_id=snapshot_id,
            entrypoints=entrypoints,
            max_samples_per_guard=max_samples_per_guard,
        )


GuardBaseline = GuardManager


_GLOBAL_APPLICABILITY_TOKENS = ("*", "all", "global", "everywhere")


def sample_falsify(
    guards: List[Any],
    *,
    snapshot_id: str = "default",
    entrypoints: Optional[List[Dict[str, Any]]] = None,
    max_samples_per_guard: int = 3,
) -> List[Dict[str, Any]]:
    """S1 guard-falsification sampler (`SWR21-018`): generate non-allowlisted bypass sampling tasks."""
    if max_samples_per_guard < 1:
        raise InvalidInputError(f"max_samples_per_guard must be >= 1, got {max_samples_per_guard}")
    tasks: List[Dict[str, Any]] = []
    ep_list = list(entrypoints or [])

    for raw in guards:
        guard = _normalize_guard_record(raw)
        if guard.status == "not_found":
            continue
        # Sample non-allowlisted entries outside declared exceptions
        exc_set = {e for e in guard.exceptions if isinstance(e, str) and e}
        candidate_entries = [
            ep for ep in ep_list if str(ep.get("path", "")) not in exc_set
        ][:max_samples_per_guard]
        sampled_ranges: List[Dict[str, Any]] = []
        for ep in candidate_entries:
            p = str(ep.get("path") or "")
            if p:
                sampled_ranges.append({
                    "path": p,
                    "line_start": max(1, int(ep.get("line_start", ep.get("line", 1)) or 1)),
                    "line_end": max(1, int(ep.get("line_end", ep.get("line", 1)) or 1)),
                })

        import hashlib as _hashlib
        ep_sig = "|".join(f"{r['path']}:{r['line_start']}-{r['line_end']}" for r in sampled_ranges)
        det_suffix = _hashlib.sha256(f"{snapshot_id}|{guard.guard_id}|{ep_sig}".encode("utf-8")).hexdigest()[:8]
        tasks.append({
            "schema_version": "2.1",
            "task_kind": "hunt",
            "task_key": f"falsify:{guard.guard_id}:{det_suffix}",
            "snapshot_id": str(snapshot_id or "default"),
            "falsification_for_guard": guard.guard_id,
            "target_guard_status": guard.status,
            "unproven_blocker": "unproven_guard_falsification",
            "exempt_allowed": bool(guard.falsified_verified),
            "hypothesis": (
                f"Falsify claimed guard '{guard.guard_id}' ({guard.mechanism}) via "
                "non-allowlisted edge entrypoints, middleware ordering gaps, or raw dispatch bypasses."
            ),
            "unit": {
                "unit_id": f"falsify-{guard.guard_id}",
                "language": "unknown",
                "ranges": sampled_ranges,
            },
        })
    return tasks


VALID_GUARD_STATUSES = ("observed", "not_found", "unknown")


def _candidate_paths(candidate: Dict[str, Any]) -> List[str]:
    """Collect every path anchored by a candidate (source, sink, and steps).

    Requirements: SWR-006(路径适用性,support) / DSR-024(support)
    """
    paths: List[str] = []
    for endpoint in (candidate.get("source") or {}, candidate.get("sink") or {}):
        path = endpoint.get("path", "")
        if path:
            paths.append(path)
    for step in candidate.get("steps") or []:
        path = step.get("path", "")
        if path:
            paths.append(path)
    return paths


def _covers_path(pattern: str, paths: List[str]) -> Optional[str]:
    """Return the first candidate path covered by ``pattern`` (substring match).

    The match is loose on purpose: a pattern covers any path containing it and
    vice versa. That looseness widens the guard-exemption surface beyond the
    exact files a guard author may have meant — a recorded design choice, not
    an oversight (SWR-006 tension record: exemptions are suggestions reviewed
    by the operator, so the wide match trades precision for recall).

    Empty patterns never match: an empty applicability/exception entry must not
    be treated as a blanket (global) match.

    Requirements: SWR-006(空模式非全局) / DSR-024(support)
    """
    if not pattern:
        return None
    for path in paths:
        if pattern in path or path in pattern:
            return path
    return None


def _normalize_guard_record(record: Any) -> GuardRecord:
    """Accept GuardRecord instances or their dict serialization.

    Requirements: SWR-006(记录归一,support) / DSR-024(support)
    """
    if isinstance(record, GuardRecord):
        return record
    if isinstance(record, dict):
        return GuardRecord.from_dict(record)
    raise InvalidInputError(
        f"Guard records must be GuardRecord instances or dicts, got {type(record).__name__}"
    )


def evaluate_guards(candidate: Dict[str, Any], guard_records: List[Any]) -> Dict[str, Any]:
    """Evaluate a candidate against guard records and decide exemption (DSR-024).

    Adjudication note (Q8-5 dead-code review, 2026-12-10): this function is
    deliberately NOT wired into the CLI dispatch pipeline -- registration never
    derives exemption state (see ``GuardManager``), and in-flight exemptions
    stay limited to task-spec ``exempt_allowed`` flags backed by
    ``falsified_verified`` evidence. It remains the executable specification of
    the three-scenario rule for embedders and the STR evidence tests
    (test_swr_006 / test_swr_008): any future pipeline wiring of guard-based
    exemption must go through this function, never around it.

    Three scenarios must never be conflated into a global effect:

    1. A registered (``observed``) guard whose applicability covers the
       candidate but whose conditions are unmet (no verifiable anchors, or no
       explicit exception for the path) does NOT exempt the candidate; the
       reason is preserved.
    2. An explicit exception (``applicability``/``exceptions`` entry covering
       the candidate path) grants exemption and preserves the evidence.
    3. A guard with ``unknown`` status never grants exemption and the overall
       decision status stays ``unknown``.

    ``not_found`` guards have no effect. No guard is ever promoted to a
    blanket/global exemption: only path-specific evidence counts.

    Returns a decision dict:
    {
        "schema_version", "exempt", "status" ("exempt" | "not_exempt" | "unknown"),
        "reasons": [...], "evidence": [...], "evaluated_guards": [...],
    }

    Requirements: SWR-006(三态不自动豁免) / DSR-024(三场景不全局生效)
    """
    if not isinstance(candidate, dict):
        raise InvalidInputError("candidate must be a dict")

    paths = _candidate_paths(candidate)
    reasons: List[str] = []
    evidence: List[Dict[str, Any]] = []
    evaluated: List[str] = []
    has_unknown = False
    has_explicit_exception = False

    if not guard_records:
        reasons.append(
            "No guards registered for this run; no guard-based exemption is available."
        )

    for raw in guard_records:
        guard = _normalize_guard_record(raw)
        if guard.status not in VALID_GUARD_STATUSES:
            raise InvalidInputError(
                f"Guard '{guard.guard_id}' has invalid status '{guard.status}'; "
                f"expected one of {VALID_GUARD_STATUSES}"
            )
        evaluated.append(guard.guard_id)

        if guard.status == "not_found":
            reasons.append(
                f"Guard '{guard.guard_id}' is not present in the environment (not_found); no effect."
            )
            continue

        if guard.status == "unknown":
            has_unknown = True
            reasons.append(
                f"Guard '{guard.guard_id}' status is unknown; exemption cannot be granted "
                f"and the decision stays unknown."
            )
            continue

        # status == "observed"
        is_global_claim = (guard.applicability or "").strip().lower() in _GLOBAL_APPLICABILITY_TOKENS
        covered_path = _covers_path(guard.applicability, paths)
        matched_exc: Optional[str] = None
        exception_path: Optional[str] = None
        for exc in guard.exceptions:
            exception_path = _covers_path(exc, paths)
            if exception_path:
                matched_exc = exc
                break

        if exception_path:
            has_explicit_exception = True
            evidence.append({
                "guard_id": guard.guard_id,
                "type": "explicit_exception",
                "exception": matched_exc,
                "covered_path": exception_path,
                "mechanism": guard.mechanism,
            })
            reasons.append(
                f"Guard '{guard.guard_id}' explicitly declares an exception covering "
                f"'{exception_path}'; exemption granted with recorded evidence."
            )
        elif is_global_claim and not guard.falsified_verified:
            reasons.append(
                f"Guard '{guard.guard_id}' claims global applicability ('{guard.applicability}') "
                "without S1 falsification verification (unproven_guard_falsification); "
                "blanket exemption prohibited and candidate not suppressed."
            )
        elif covered_path:
            if not guard.anchors:
                reasons.append(
                    f"Guard '{guard.guard_id}' is registered and applies to '{covered_path}' "
                    f"but its conditions are unmet: no verifiable anchors; no exemption."
                )
            else:
                reasons.append(
                    f"Guard '{guard.guard_id}' is active and applies to '{covered_path}' "
                    f"without an explicit exception for this path; no exemption."
                )
        else:
            reasons.append(
                f"Guard '{guard.guard_id}' applicability does not cover this candidate; "
                f"recorded without granting any global exemption."
            )

    if has_unknown:
        # Scenario 3 dominates: an unknown guard can never yield an exemption.
        status = "unknown"
        exempt = False
    elif has_explicit_exception:
        status = "exempt"
        exempt = True
    else:
        status = "not_exempt"
        exempt = False

    return {
        "schema_version": "2.1",
        "exempt": exempt,
        "status": status,
        "reasons": reasons,
        "evidence": evidence,
        "evaluated_guards": evaluated,
    }
