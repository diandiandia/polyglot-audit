"""Independent verification engine, 4-way verdicts, and second-opinion adjudication.

Implements DSR-027 / DSR-061 / DSR-062 / SD-05 / SR-008 / SR-009 / DSR-028:
- Four formal verdicts: confirmed, needs_validation, rejected, unverified.
- Static proof yields E2; absence of E3 strictly enforced.
- Independent second opinion adjudication for High/Critical findings.
- Bounded variant search across the snapshot.
- Rating factor reasons are mandatory: a confirmed claim without a non-empty
  impact_why / exploitability_why is demoted to needs_validation with the
  gap recorded as a blocker — canned factor reasons are never fabricated
  (SWR-011 / DSR-028: 缺失因子或理由拒绝定级). No path here fabricates
  observed justification of any kind: ratings carry only recorded factor
  reasons (RatingEngine rejects the empty ones), and the second-opinion
  adjudication record carries only observed evidence — its former canned
  primary-evidence rationale (the last canned fallback, O-09) states the
  honest absence instead.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-008  独立验证：证伪与证据推理，区分 confirmed/needs_validation/rejected/unverified
#   绑定实现: DSR-027, DSR-061, DSR-062
# SWR-009  E1/E2 裁决校验：E2 需新 attempt 与逐跳证据；首版禁用 E3 声称
#   绑定实现: DSR-027
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import copy
import datetime
import uuid
from typing import Any, Dict, List, Optional, Tuple

from auditkit.analysis.dedup import build_fingerprint_record
from auditkit.analysis.rating import RatingEngine
from auditkit.contracts.errors import InvalidInputError
from auditkit.contracts.semantic_validator import (
    ALLOWED_BLOCKERS,
    SemanticValidator,
    calculate_severity,
    calculate_validation_priority,
    downgrade_to_e1,
)
from auditkit.inventory.languages import detect_language

SECOND_OPINION_SEVERITIES = ("High", "Critical")

# Honest downgrade record attached to a confirmed claim that was demoted to
# needs_validation because mandatory rating/trace inputs were missing. The
# structure preserves WHAT was claimed and WHY it could not stand, so the
# demotion is auditable instead of silent.


def derive_languages(candidate: Dict[str, Any]) -> List[str]:
    """Derive the finding languages from observable candidate facts (P-04).

    No field may carry a fabricated default: the previous hard-coded
    ``"python"`` fallback mislabelled every non-Python candidate whose source
    omitted ``lang`` (e.g. a JS/TS finding rendered as Python). Explicit
    ``source.lang`` wins; otherwise the language is detected from the source
    and sink path extensions so cross-language chains list both sides. When
    nothing is observable the honest value is ``"unknown"``.

    Requirements: SWR-010(发现语言字段,support) / DSR-027(support)
    """
    source = candidate.get("source") or {}
    sink = candidate.get("sink") or {}
    langs: List[str] = []
    explicit = source.get("lang")
    if explicit:
        langs.append(str(explicit))
    for endpoint in (source, sink):
        detected = detect_language(endpoint.get("path", ""))
        if detected != "unknown" and detected not in langs:
            langs.append(detected)
    return langs or ["unknown"]


def bounded_variant_search(
    snapshot_files: Dict[str, Any],
    confirmed_finding: Dict[str, Any],
    max_variants: int = 5,
    max_files: int = 20,
) -> Dict[str, Any]:
    """Bounded variant search for a confirmed finding (DSR-062).

    Searches snapshot files for other occurrences of the confirmed finding's
    sink pattern (sink symbol call sites), excluding the confirmed location
    itself. Search scope is capped by ``max_files`` and result count by
    ``max_variants``; unsearched areas and truncation reasons are recorded
    explicitly. Every variant carries
    ``requires_independent_verification: True``: sharing the same sink never
    counts as independent confirmation.

    ``snapshot_files`` maps relative path -> file content (str or list of lines).

    Returns:
    {
        "schema_version", "variants": [...],
        "searched_files": int, "total_files": int,
        "truncated": bool, "reason": str, "unsearched_files": [...],
    }

    Requirements: SWR-008(变体需独立验证), SWR-010(support) / DSR-062(上限与未搜记录)
    """
    if not isinstance(snapshot_files, dict):
        raise InvalidInputError("snapshot_files must be a dict of path -> content")
    if max_variants < 1:
        raise InvalidInputError(f"max_variants must be >= 1, got {max_variants}")
    if max_files < 1:
        raise InvalidInputError(f"max_files must be >= 1, got {max_files}")

    sink = confirmed_finding.get("sink") or {}
    symbol = (sink.get("symbol") or "").strip()
    sink_path = sink.get("path", "")
    sink_line = sink.get("line")

    paths = sorted(snapshot_files.keys())
    total_files = len(paths)
    searched_paths = paths[:max_files]
    unsearched_files = paths[max_files:]

    variants: List[Dict[str, Any]] = []
    truncated_reasons: List[str] = []

    if not symbol:
        truncated_reasons.append(
            "Confirmed finding declares no sink symbol; no searchable pattern available."
        )

    variant_cap_hit = False
    for path in searched_paths:
        if variant_cap_hit:
            unsearched_files.append(path)
            continue
        content = snapshot_files[path]
        lines = content if isinstance(content, list) else str(content).splitlines()
        for line_no, line in enumerate(lines, start=1):
            if path == sink_path and sink_line is not None and line_no == sink_line:
                continue
            if symbol and symbol.lower() in line.lower():
                if len(variants) >= max_variants:
                    variant_cap_hit = True
                    truncated_reasons.append(
                        f"Variant cap {max_variants} reached; remaining matches in "
                        f"'{path}' and later files were not enumerated."
                    )
                    break
                variants.append({
                    "schema_version": "2.1",
                    "variant_id": f"var-{len(variants) + 1:03d}",
                    "path": path,
                    "line": line_no,
                    "snippet": line.strip()[:200],
                    "pattern": f"sink symbol '{symbol}'",
                    "source_finding_id": confirmed_finding.get("finding_id", ""),
                    "requires_independent_verification": True,
                    "evidence_requirements": (
                        "An independent source-to-sink trace with its own anchors and "
                        "provenance is required; sharing the same sink does not "
                        "constitute independent confirmation."
                    ),
                })

    if len(searched_paths) < total_files:
        truncated_reasons.append(
            f"File cap {max_files} reached: searched {len(searched_paths)} of "
            f"{total_files} snapshot files."
        )

    truncated = bool(truncated_reasons)
    return {
        "schema_version": "2.1",
        "variants": variants,
        "searched_files": len(searched_paths),
        "total_files": total_files,
        "truncated": truncated,
        "reason": "; ".join(truncated_reasons) if truncated else "",
        "unsearched_files": unsearched_files,
    }


def _map_to_closed_blockers(raw_blockers: Optional[List[str]]) -> Tuple[List[str], List[str]]:
    """Normalize arbitrary blocker notes into closed V2.1 `ALLOWED_BLOCKERS` enum values."""
    closed: List[str] = []
    details: List[str] = []
    for raw in raw_blockers or []:
        text = str(raw or "").strip()
        if not text:
            continue
        details.append(text)
        if text in ALLOWED_BLOCKERS:
            code = text
        elif "runtime" in text.lower() or "config" in text.lower():
            code = "missing_runtime_config"
        elif "dependency" in text.lower() or "external" in text.lower():
            code = "missing_external_dependency"
        elif "ambiguous" in text.lower():
            code = "ambiguous_call_target"
        elif "cap" in text.lower() or "truncat" in text.lower():
            code = "soft_cap_truncated"
        elif "guard" in text.lower() or "falsif" in text.lower():
            code = "unproven_guard_falsification"
        elif "env" in text.lower():
            code = "environmental_blocker"
        else:
            code = "insufficient_evidence"
        if code not in closed:
            closed.append(code)
    return (closed or ["insufficient_evidence"]), details


class Verifier:
    """Evaluates candidates independently and produces verified Findings (`SWR21-020`)."""

    def __init__(
        self,
        semantic_validator: Optional[SemanticValidator] = None,
        enforce_attempt_gate: bool = True,
    ) -> None:
        self.validator = semantic_validator or SemanticValidator()
        self.enforce_attempt_gate = enforce_attempt_gate

    def build_verify_task(self, candidate: Dict[str, Any], snapshot_id: str = "") -> Dict[str, Any]:
        """Build a verify-kind task specification for a candidate (DSR-027).

        The returned spec is enqueued through the LED task queue by
        ``AuditAppService._enqueue_verify_tasks`` (validated against the
        task_spec contract before enqueue). The spec declares role ``verify``,
        its output contract, and requires a
        fresh ``verify_attempt_id`` distinct from the hunt attempt for an E2
        verdict. ``snapshot_id`` anchors the packet header to the frozen
        snapshot the hunt ran against (RUN-LESSONS: a verify packet without
        it rendered an empty snapshot header, leaving the worker to verify
        against nothing).

        Requirements: SWR-008(独立验证任务) / DSR-027(verify规格,新attempt)
        """
        if not isinstance(candidate, dict):
            raise InvalidInputError("candidate must be a dict")
        cand_id = candidate.get("candidate_id", "")
        if not cand_id:
            raise InvalidInputError("candidate is missing candidate_id")
        # Real-model shape guard (same family as the dedup pool guard,
        # RUN-LESSONS L-07/O-01): provenance must be the contract dict
        # {hunt_tasks, snapshot_id}. A real worker emitted it as a bare
        # string; an unguarded .get chain there escaped as AttributeError
        # through the submit path and killed the whole dispatch loop. Reject
        # via InvalidInputError so the DSR-018 bounded-retry path contains
        # it task-locally instead.
        provenance = candidate.get("provenance")
        if not isinstance(provenance, dict):
            raise InvalidInputError(
                "candidate provenance must be a dict with hunt_tasks/snapshot_id, "
                f"got {type(provenance).__name__}"
            )
        hunt_tasks = provenance.get("hunt_tasks", [])
        resolved_snapshot = (
            snapshot_id
            or candidate.get("snapshot_id", "")
            or provenance.get("snapshot_id", "")
        )

        spec: Dict[str, Any] = {
            "schema_version": "2.1",
            "task_kind": "verify",
            "role": "verify",
            "verify_task_id": f"vt-{uuid.uuid4().hex[:8]}",
            "candidate_id": cand_id,
            "output_contract": (
                "Return a verdict object (confirmed | needs_validation | rejected | "
                "unverified) with evidence anchors and provenance; a confirmed verdict "
                "requires a verify_attempt_id distinct from the hunt attempt. "
                "STEPS MUST BE OBJECTS: steps = [{path, line, role, note}] with role "
                "source/hop/sink -- never plain \"path:LINE explanation\" strings or 'propagate'. "
                "A CONFIRMED record MUST also carry: remediation = {change: '<what "
                "to change>', regression_test: '<how to verify the fix>'}, languages "
                "= ['<language>'], and a guards analysis (even when the honest "
                "answer is 'no guard observed on this path'). "
                "RATING FACTOR REASONS ARE MANDATORY FOR CONFIRMED VERDICTS: a "
                "confirmed record must carry rating = {impact: 1-4, exploitability: "
                "1-4, factor_reasons: {impact_why: '<concrete code-level reason the "
                "damage happens>', exploitability_why: '<concrete reason the path is "
                "reachable under the observed preconditions>'}}. Do NOT invent "
                "severity/urgency fields -- the program derives them."
            ),
            "requires_new_attempt": True,
            "input": {
                "candidate": candidate,
                "hunt_tasks": list(hunt_tasks),
            },
        }
        if resolved_snapshot:
            # Omitted when unknown (honest absence, never an empty-string
            # claim); the packet renderer falls back to the run's snapshot.
            spec["snapshot_id"] = resolved_snapshot
        return spec

    def create_finding_from_candidate(
        self,
        candidate: Dict[str, Any],
        verdict: str,
        verify_task_id: str,
        *,
        impact: int = 3,
        exploitability: int = 3,
        impact_why: str = "",
        exploitability_why: str = "",
        remediation: Optional[Dict[str, Any]] = None,
        blockers: Optional[List[str]] = None,
        validation_plan: str = "",
        counter_evidence: Optional[Dict[str, Any]] = None,
        unverified_reason: str = "",
        adjustment: Optional[Dict[str, Any]] = None,
        verify_attempt_id: str = "",
        hunt_attempt_id: str = "",
        snapshot_files: Optional[Dict[str, Any]] = None,
        max_variants: int = 5,
        max_files: int = 20,
    ) -> Dict[str, Any]:
        """Construct structured Finding object complying with IFC-02.

        Rating factor reasons are mandatory (SWR-011 / DSR-028: 缺失因子或理由
        拒绝定级). A ``confirmed`` claim whose ``impact_why`` or
        ``exploitability_why`` is empty/blank is NOT silently graded with a
        canned justification: it is demoted to ``needs_validation`` with the
        concrete gap recorded in ``blockers`` ("missing rating factor reason:
        ...") and an ``evidence_history`` transition record. A ``needs_validation`` finding
        without factor reasons stays pending with a rating that carries only
        the numbers and the validation priority — no fabricated
        ``factor_reasons``. The previous canned defaults
        ("Demonstrated sensitive sink reachability" /
        "Attacker input unchecked") fabricated the observed justification for
        a severity and were removed.

        The same no-fabrication rule governs the confirmed finding's attack
        fields: ``attacker`` and ``preconditions`` are carried into the
        finding ONLY when the worker record (candidate) or the caller
        recorded them — otherwise the keys stay absent so the report renders
        its honest placeholders ("unknown" / "none recorded"). A missing
        remediation is stated as "not recorded" (change/regression_test)
        anchored at the observed sink location; the former generic advice
        ("Enforce strict input validation and safe APIs") fabricated a fix
        nobody proposed (SWR-010 / SR-008).

        Requirements: SWR-008(四态处置), SWR-009(E2新attempt,逐跳证据), SWR-011(缺理由降级) / DSR-027(裁决), DSR-028(因子理由必填)
        """
        finding_id = f"F-{uuid.uuid4().hex[:6].upper()}"
        cand_id = candidate.get("candidate_id", "")
        _prov = candidate.get("provenance")
        hunt_tasks = _prov.get("hunt_tasks", []) if isinstance(_prov, dict) else []
        # SWD ledger invariant: CANDIDATE 合并保留全量来源 ID. Dedup merges
        # record their merged duplicates on the representative candidate; the
        # finding must carry the FULL source set, not just the representative.
        candidate_refs = [cand_id] if cand_id else []
        for mid in candidate.get("merged_source_ids") or []:
            if isinstance(mid, str) and mid and mid not in candidate_refs:
                candidate_refs.append(mid)

        finding: Dict[str, Any] = {
            "schema_version": "2.1",
            "finding_id": finding_id,
            "candidate_refs": candidate_refs,
            "fingerprint": build_fingerprint_record(candidate),
            "verdict": verdict,
            "evidence_level": "E2" if verdict == "confirmed" else "E1",
            "provenance": {
                "candidates": candidate_refs,
                "hunt_tasks": list(hunt_tasks),
                "verify_tasks": [verify_task_id],
            },
        }

        # Rating factor bounds are checked once here so every branch (and the
        # demotion path below) fails on the same explicit condition
        # (DSR-028: 穷举因子两端越界拒绝).
        for name, value in (("impact", impact), ("exploitability", exploitability)):
            if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= 4):
                raise InvalidInputError(f"{name} must be integer 1..4, got {value!r}")

        # Observed reasons only: blank/whitespace input is treated as missing,
        # never replaced with canned text (SWR-011 / DSR-028).
        impact_why_s = (impact_why or "").strip()
        exploitability_why_s = (exploitability_why or "").strip()
        missing_factor_reasons = [
            name for name, value in (
                ("impact_why", impact_why_s),
                ("exploitability_why", exploitability_why_s),
            ) if not value
        ]

        if verdict == "confirmed":
            # DSR-027: an E2 (confirmed) verdict must come from a fresh
            # verification attempt, distinct from the hunt attempt. The gate
            # is evaluated against the CLAIMED verdict before any demotion,
            # so missing factor reasons can never be used to bypass it.
            _prov = candidate.get("provenance")
            hunt_attempt = hunt_attempt_id or (
                _prov.get("hunt_attempt_id", "") if isinstance(_prov, dict) else ""
            )
            if self.enforce_attempt_gate:
                if not verify_attempt_id:
                    raise InvalidInputError(
                        "Confirmed (E2) verdict requires a non-empty "
                        "provenance.verify_attempt_id (a fresh verification attempt)"
                    )
                if hunt_attempt and verify_attempt_id == hunt_attempt:
                    raise InvalidInputError(
                        "Confirmed (E2) verdict requires a new verification attempt: "
                        f"verify_attempt_id '{verify_attempt_id}' must differ from the "
                        f"hunt attempt '{hunt_attempt}'"
                    )
            elif verify_attempt_id and hunt_attempt and verify_attempt_id == hunt_attempt:
                raise InvalidInputError(
                    "Confirmed (E2) verdict requires a new verification attempt: "
                    f"verify_attempt_id '{verify_attempt_id}' must differ from the "
                    f"hunt attempt '{hunt_attempt}'"
                )
            if verify_attempt_id:
                finding["provenance"]["verify_attempt_id"] = verify_attempt_id

            demotion_blockers: List[str] = [
                f"missing rating factor reason: {name}" for name in missing_factor_reasons
            ]
            steps = candidate.get("steps") or []
            if not steps:
                # SWR-009: E2 requires per-hop evidence. When the candidate
                # carries no trace, no canned two-step trace is fabricated —
                # the finding stays pending with the gap recorded.
                demotion_blockers.append(
                    "missing per-hop trace steps: a confirmed (E2) finding requires "
                    "an observed source-to-sink trace"
                )

            if demotion_blockers:
                return self._demote_confirmed_claim(
                    finding,
                    candidate,
                    demotion_blockers,
                    impact=impact,
                    exploitability=exploitability,
                    adjustment=adjustment,
                )

            # The rating matrix, its bounded adjustment and the urgency
            # recalculation have one authority (RatingEngine, DSR-028): the
            # verifier delegates instead of duplicating the matrix here, so an
            # explicitly declared adjustment can never be silently ignored.
            rating_dict: Dict[str, Any] = RatingEngine.compute_rating(
                impact=impact,
                exploitability=exploitability,
                impact_why=impact_why_s,
                exploitability_why=exploitability_why_s,
                adjustment=adjustment,
            )

            source = candidate.get("source", {})
            sink = candidate.get("sink", {})

            # SWR-010 / SR-008: attacker profile, attack preconditions and
            # remediation are worker-OBSERVED fields. The former unconditional
            # canned values ("remote_unauth", "Default configuration", generic
            # remediation advice) fabricated attack conditions that nobody
            # recorded — they are now passed through only when the worker
            # record carries them, and honestly stated as absent otherwise.
            recorded_attacker = candidate.get("attacker")
            if isinstance(recorded_attacker, str) and recorded_attacker.strip():
                finding["attacker"] = recorded_attacker
            recorded_preconditions = candidate.get("preconditions")
            if (
                isinstance(recorded_preconditions, list)
                and recorded_preconditions
                and all(isinstance(p, str) and p.strip() for p in recorded_preconditions)
            ):
                finding["preconditions"] = list(recorded_preconditions)

            recorded_remediation: Optional[Dict[str, Any]]
            if isinstance(remediation, dict) and remediation:
                recorded_remediation = remediation
            elif isinstance(candidate.get("remediation"), dict) and candidate["remediation"]:
                recorded_remediation = candidate["remediation"]
            else:
                # No remediation was recorded by any worker. The semantic
                # contract requires a non-empty remediation object on a
                # confirmed finding, so the absence is stated explicitly
                # instead of inventing generic advice: only the observed
                # sink anchor is kept; change/regression_test are "not
                # recorded" (SR-008: 缺失如实缺省，不虚构).
                recorded_remediation = {
                    "where": f"{sink.get('path')}:{sink.get('line', 1)}",
                    "change": "not recorded",
                    "regression_test": "not recorded",
                }

            finding.update({
                "title": f"Confirmed vulnerability in {sink.get('path', 'unknown')}",
                "issue": candidate.get("issue", "general"),
                "languages": derive_languages(candidate),
                "source": source,
                "sink": sink,
                "steps": steps,
                "guards": [],
                "rating": rating_dict,
                "remediation": recorded_remediation,
                "variants": [],
            })

            # DSR-062: bounded variant search produces real variants when a
            # snapshot is available; coverage and truncation are recorded.
            if snapshot_files is not None:
                variant_result = bounded_variant_search(
                    snapshot_files,
                    finding,
                    max_variants=max_variants,
                    max_files=max_files,
                )
                finding["variants"] = [
                    f"{v.get('path', '')}:{v.get('line', '')}"
                    for v in variant_result["variants"]
                ]
                finding["variant_search"] = {
                    "matches": variant_result["variants"],
                    "searched_files": variant_result["searched_files"],
                    "total_files": variant_result["total_files"],
                    "truncated": variant_result["truncated"],
                    "reason": variant_result["reason"],
                    "unsearched_files": variant_result["unsearched_files"],
                }

        elif verdict == "needs_validation":
            # SR-008 / DSR-027: the pending disposition must carry the REAL
            # open question — a canned blocker or plan would fabricate the
            # reason the finding could not be resolved.
            if not blockers or not isinstance(blockers, list):
                raise InvalidInputError(
                    "needs_validation verdict requires the actual open "
                    "'blockers' (non-empty list); a canned blocker would "
                    "fabricate the unresolved condition (SR-008)"
                )
            if not (validation_plan or "").strip():
                raise InvalidInputError(
                    "needs_validation verdict requires a concrete "
                    "'validation_plan' stating how the blocker is resolved"
                )
            if missing_factor_reasons:
                # SWR-011 / DSR-028: missing factor reasons keep the item
                # pending WITHOUT fabricating them — the rating carries the
                # observed numbers and the validation priority only.
                rating_dict = self._pending_rating(impact, exploitability)
            else:
                # The rating matrix has one authority (RatingEngine,
                # DSR-028); pending findings are restricted to the validation
                # priority (SR-011 — no repair urgency).
                rating_dict = RatingEngine.compute_rating(
                    impact=impact,
                    exploitability=exploitability,
                    impact_why=impact_why_s,
                    exploitability_why=exploitability_why_s,
                )
                rating_dict.pop("calculated_urgency", None)
                rating_dict.pop("final_urgency", None)
                rating_dict.pop("factor_reasons", None)
                rating_dict.pop("adjustment", None)
            rating_dict["validation_priority"] = calculate_validation_priority(impact, exploitability)
            closed_blockers, detail_blockers = _map_to_closed_blockers(blockers)
            eff_plan = validation_plan
            if detail_blockers and any(d not in ALLOWED_BLOCKERS for d in detail_blockers):
                eff_plan = f"{validation_plan} (blockers: {'; '.join(detail_blockers)})"
            finding.update({
                "title": f"Potential issue needing validation in {candidate.get('sink', {}).get('path', 'unknown')}",
                "issue": candidate.get("issue", "general"),
                "languages": derive_languages(candidate),
                "blockers": closed_blockers,
                "validation_plan": eff_plan,
                "rating": rating_dict,
            })

        elif verdict == "rejected":
            # SR-008 / DSR-027: a rejection without observed counter evidence
            # is forbidden — a canned rationale would fabricate the refutation.
            if not isinstance(counter_evidence, dict) or not (
                counter_evidence.get("rationale") or counter_evidence.get("reason") or ""
            ).strip():
                raise InvalidInputError(
                    "Rejected verdict requires observed counter evidence with a "
                    "non-empty 'rationale'; rejecting without counter evidence "
                    "is prohibited (SR-008)"
                )
            finding.update({"counter_evidence": counter_evidence})

        elif verdict == "unverified":
            # SR-008: unverified is a queue disposition, not a verdict — it
            # must state its own real reason instead of a fabricated default.
            if not (unverified_reason or "").strip():
                raise InvalidInputError(
                    "Unverified disposition requires a non-empty "
                    "'unverified_reason' stating why verification did not happen"
                )
            finding.update({"unverified_reason": unverified_reason})

        # Run semantic validation to ensure contract compliance
        self.validator.validate_finding(finding)
        return finding

    # ------------------------------------------------------------------
    # SWR-011 / DSR-028: honest degradation for incomplete confirmations.
    # ------------------------------------------------------------------
    @staticmethod
    def _pending_rating(impact: int, exploitability: int) -> Dict[str, Any]:
        """Pending rating built from observed numbers only (no fabricated text).

        Carries no ``factor_reasons`` (none were observed) and no repair
        urgency (SR-011: pending findings carry the validation priority).
        Satisfies SemanticValidator.validate_rating(is_confirmed=False).

        Requirements: SWR-011(未决无修复紧迫度) / DSR-028(仅验证优先级)
        """
        return {
            "schema_version": "2.1",
            "impact": impact,
            "exploitability": exploitability,
            "calculated_severity": calculate_severity(impact, exploitability),
            "final_severity": calculate_severity(impact, exploitability),
            "validation_priority": calculate_validation_priority(impact, exploitability),
        }

    def _demote_confirmed_claim(
        self,
        finding: Dict[str, Any],
        candidate: Dict[str, Any],
        demotion_blockers: List[str],
        *,
        impact: int,
        exploitability: int,
        adjustment: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Demote a confirmed claim that lacks mandatory inputs (SR-008).

        A confirmed (E2) verdict without the mandatory rating factor reasons
        (or without the per-hop trace) cannot be graded: instead of fabricating
        a canned justification, the claim stays pending (needs_validation) with
        the concrete gap recorded verbatim in ``blockers`` and the auditable
        ``evidence_history`` transition record. The validation plan states exactly what must
        be observed before the claim can be re-confirmed.

        Requirements: SWR-008(缺证据不确认), SWR-011(缺理由转待验证) / DSR-027(缺事实转needs_validation)
        """
        finding["verdict"] = "needs_validation"
        finding["evidence_level"] = "E1"
        sink = candidate.get("sink") or {}
        source = candidate.get("source") or {}
        steps = candidate.get("steps") or []

        if adjustment is not None:
            # SR-011: a declared operator adjustment is never silently
            # ignored — on the demoted (pending) rating it is explicitly
            # recorded as unapplied, because pending items carry no repair
            # grade to adjust.
            demotion_blockers = list(demotion_blockers) + [
                "declared manual adjustment not applied: pending findings carry "
                "no repair urgency to adjust"
            ]

        plan_parts: List[str] = []
        if any("impact_why" in b or "exploitability_why" in b for b in demotion_blockers):
            plan_parts.append(
                "record the observed impact and exploitability reasons "
                "(impact_why / exploitability_why) from the verified trace, then "
                "re-rate via RatingEngine"
            )
        if any("per-hop trace steps" in b for b in demotion_blockers):
            plan_parts.append(
                "record the observed per-hop source-to-sink trace and re-attempt "
                "the E2 confirmation with the completed trace"
            )
        validation_plan = "; ".join(plan_parts) or (
            "re-run verification and record the missing evidence before confirming"
        )

        # Real observed trace data (source/sink/steps) is carried into the
        # pending item when present — it is the verifier's evidence, not a
        # fabricated anchor.
        closed_blockers, detail_blockers = _map_to_closed_blockers(demotion_blockers)
        if detail_blockers:
            validation_plan = f"{validation_plan} (missing: {'; '.join(detail_blockers)})"
        finding.update({
            "title": f"Potential issue needing validation in {sink.get('path', 'unknown')}",
            "issue": candidate.get("issue", "general"),
            "languages": derive_languages(candidate),
            "blockers": closed_blockers,
            "validation_plan": validation_plan,
            "rating": self._pending_rating(impact, exploitability),
        })
        if source:
            finding["source"] = source
        if sink:
            finding["sink"] = sink
        if steps:
            finding["steps"] = steps
        # V2.1 finding schema conformance: demotion lineage lives in the
        # designed `evidence_history` transition channel (the free-form
        # `demoted_from` marker violated the closed property set).
        finding.setdefault("evidence_history", []).append({
            "from_level": "E2",
            "to_level": "E1",
            "attempt_id": str((finding.get("provenance") or {}).get("verify_attempt_id") or "pending-verify"),
            "reason": f"demoted confirmed claim to needs_validation: {'; '.join(detail_blockers)}",
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        })

        self.validator.validate_finding(finding)
        return finding

    def adjudicate_second_opinion(
        self,
        finding: Dict[str, Any],
        second_opinion_verdict: str,
        second_opinion_reason: str,
        second_opinion_anchor: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Adjudicate an independent second opinion (DSR-061).

        Only High/Critical severity findings are in scope: findings of any
        other final severity raise InvalidInputError. On agreement the finding
        is corroborated; on conflict both sides are preserved structurally
        (primary/secondary verdict + evidence + anchor) and the finding is
        conservatively demoted to needs_validation.

        ``second_opinion_anchor`` optionally records where the secondary
        evidence was observed (e.g. {"path": ..., "line": ...}).

        Requirements: SWR-008(冲突保守降级) / DSR-061(双方证据保留)
        """
        rating = finding.get("rating") or {}
        severity = rating.get("final_severity") or rating.get("calculated_severity")
        if severity not in SECOND_OPINION_SEVERITIES:
            raise InvalidInputError(
                f"Independent second opinion is required only for High/Critical "
                f"findings; finding severity is '{severity or 'unknown'}'"
            )

        primary_anchor = {
            "path": (finding.get("sink") or {}).get("path", ""),
            "line": (finding.get("sink") or {}).get("line"),
        }
        # SWR-011 / O-09: the primary side of the adjudication record carries
        # OBSERVED evidence only. The former fallback fabricated a canned
        # rationale ("a trace from source to sink") even for findings that
        # recorded no trace at all; the honest record states what was (not)
        # recorded and anchors only the steps that actually exist.
        recorded_steps = finding.get("steps") or []
        primary_evidence = finding.get("counter_evidence") or {
            "rationale": (
                "primary evidence rationale was not recorded on the finding; "
                "the anchors below are the trace steps it did record"
                if recorded_steps
                else "no primary evidence was recorded on the finding"
            ),
            "anchors": recorded_steps,
        }

        first_verdict = finding["verdict"]
        if first_verdict == second_opinion_verdict:
            # Second opinion corroborates the primary verdict.
            finding.setdefault("provenance", {}).setdefault("verify_tasks", []).append(
                "second_opinion_corroborated"
            )
            finding["second_opinion"] = {
                "schema_version": "2.1",
                "resolution": "corroborated",
                "primary": {
                    "verdict": first_verdict,
                    "evidence": primary_evidence,
                    "anchor": primary_anchor,
                },
                "secondary": {
                    "verdict": second_opinion_verdict,
                    "evidence": {"rationale": second_opinion_reason},
                    "anchor": second_opinion_anchor or {},
                },
            }
            return finding

        # Conflict detected! Preserve both sides structurally and demote to
        # needs_validation (conservative resolution).
        finding["second_opinion"] = {
            "schema_version": "2.1",
            "resolution": "conflict_demoted",
            "primary": {
                "verdict": first_verdict,
                "evidence": primary_evidence,
                "anchor": primary_anchor,
            },
            "secondary": {
                "verdict": second_opinion_verdict,
                "evidence": {"rationale": second_opinion_reason},
                "anchor": second_opinion_anchor or {},
            },
        }
        # Single monotonic downgrade sink (`downgrade_to_e1`): preserve both
        # on-disk prove/<id>.json and the disputed prove_record for audit
        # history alongside the E3 -> E1 ratchet (SD §4.7 / test_verifier_gates).
        downgraded = downgrade_to_e1(
            finding,
            reason=f"second opinion conflict demotion: {first_verdict} vs {second_opinion_verdict}",
            attempt_id=str((finding.get("provenance") or {}).get("verify_attempt_id") or "second-opinion"),
            preserve_prove_record=True,
        )
        downgraded["validation_plan"] = (
            f"Resolve conflict ({first_verdict} vs {second_opinion_verdict}: "
            f"{second_opinion_reason}) via dynamic execution or manual inspection"
        )
        return downgraded

    def adjudicate(self, bundle: Dict[str, Any]) -> Dict[str, Any]:
        """Unified V2.1 adjudication entry point (`SD §4.7`, `SWR21-020`).

        Supports:
        - Candidate -> Verdict with independent `verify_attempt_id`, soft hop/file caps,
          and heterogeneous second-opinion OR single-model reverse-challenge review.
        - External `--adjudicate` promotion of an `E1` pending finding to `confirmed (E2)`
          or `rejected` using a new `verify_attempt_id` without modifying snapshot/Hunt state.
        """
        if not isinstance(bundle, dict):
            raise InvalidInputError("adjudicate bundle must be an object")

        if bundle.get("external_adjudication") is not None and isinstance(bundle.get("finding"), dict):
            finding = copy.deepcopy(bundle["finding"])
            ext = bundle["external_adjudication"]
            verdict = str(ext.get("verdict") or "confirmed")
            verify_att = str(bundle.get("verify_attempt_id") or ext.get("verify_attempt_id") or "").strip()
            if not verify_att:
                raise InvalidInputError("External adjudication requires non-empty verify_attempt_id")
            prov = finding.get("provenance") or {}
            hunt_att = set(prov.get("hunt_attempt_ids") or [])
            if prov.get("hunt_attempt_id"):
                hunt_att.add(str(prov["hunt_attempt_id"]))
            if bundle.get("hunt_attempt_id"):
                hunt_att.add(str(bundle["hunt_attempt_id"]))
            if verify_att in hunt_att:
                raise InvalidInputError("Adjudication verify_attempt_id must differ from hunt_attempt_id")
            prev_level = str(finding.get("evidence_level") or "E1")
            finding["verdict"] = verdict
            finding["evidence_level"] = "E2" if verdict == "confirmed" else "E1"
            finding.setdefault("provenance", {})["verify_attempt_id"] = verify_att
            if verdict == "confirmed":
                for opt_k in ("title", "source", "sink", "steps", "remediation", "languages", "guards", "attacker", "preconditions"):
                    if opt_k in ext and ext[opt_k] is not None:
                        finding[opt_k] = copy.deepcopy(ext[opt_k])
                finding = RatingEngine.apply(
                    finding,
                    impact=ext.get("impact"),
                    exploitability=ext.get("exploitability"),
                    impact_why=ext.get("impact_why"),
                    exploitability_why=ext.get("exploitability_why"),
                )
            elif verdict == "rejected":
                ce = ext.get("counter_evidence") or {
                    "rationale": ext.get("reason") or "Externally rejected",
                    "anchors": ext.get("anchors") or [],
                }
                ce_anchors = ce.get("anchors") if isinstance(ce, dict) else None
                if not isinstance(ce_anchors, list) or not ce_anchors:
                    raise InvalidInputError(
                        "External rejection requires at least one counter_evidence anchor"
                    )
                finding["counter_evidence"] = ce
            finding.setdefault("evidence_history", []).append({
                "from_level": prev_level,
                "to_level": finding["evidence_level"],
                "attempt_id": verify_att,
                "reason": str(ext.get("reason") or ext.get("external_facts") or "external adjudication"),
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            })
            self.validator.validate_finding(finding)
            return {"finding": finding, "gaps": []}

        candidate = bundle.get("candidate")
        if not isinstance(candidate, dict):
            raise InvalidInputError("adjudicate bundle requires 'candidate' or 'finding'")

        soft_caps = bundle.get("soft_caps") or {}
        max_hops = int(soft_caps.get("max_hops") or bundle.get("max_hops") or 20)
        max_files = int(soft_caps.get("max_files") or bundle.get("max_files") or 20)
        max_variants = int(soft_caps.get("max_variants") or bundle.get("max_variants") or 5)
        gaps: List[Dict[str, Any]] = []

        steps = list(candidate.get("steps") or [])
        verdict = str(bundle.get("verdict") or "confirmed")
        if verdict == "confirmed" and len(steps) > max_hops:
            gaps.append({
                "gap_kind": "soft_cap_truncated",
                "dimension": "max_hops",
                "reason": f"Trace step count {len(steps)} exceeded soft cap {max_hops}",
            })
            finding = self.create_finding_from_candidate(
                {**candidate, "steps": steps[:max_hops]},
                "needs_validation",
                str(bundle.get("verify_task_id") or f"vt-{uuid.uuid4().hex[:8]}"),
                impact=int(bundle.get("impact") or 3),
                exploitability=int(bundle.get("exploitability") or 3),
                impact_why=str(bundle.get("impact_why") or ""),
                exploitability_why=str(bundle.get("exploitability_why") or ""),
                blockers=["soft_cap_truncated"],
                validation_plan=f"Trace truncated at soft cap {max_hops} hops; extend path inspection",
                verify_attempt_id=str(bundle.get("verify_attempt_id") or ""),
                hunt_attempt_id=str(bundle.get("hunt_attempt_id") or ""),
            )
            return {"finding": finding, "gaps": gaps}

        finding = self.create_finding_from_candidate(
            candidate,
            verdict,
            str(bundle.get("verify_task_id") or f"vt-{uuid.uuid4().hex[:8]}"),
            impact=int(bundle.get("impact") or 3),
            exploitability=int(bundle.get("exploitability") or 3),
            impact_why=str(bundle.get("impact_why") or ""),
            exploitability_why=str(bundle.get("exploitability_why") or ""),
            remediation=bundle.get("remediation"),
            blockers=bundle.get("blockers"),
            validation_plan=str(bundle.get("validation_plan") or ""),
            counter_evidence=bundle.get("counter_evidence"),
            unverified_reason=str(bundle.get("unverified_reason") or ""),
            adjustment=bundle.get("adjustment"),
            verify_attempt_id=str(bundle.get("verify_attempt_id") or ""),
            hunt_attempt_id=str(bundle.get("hunt_attempt_id") or ""),
            snapshot_files=bundle.get("snapshot_files"),
            max_variants=max_variants,
            max_files=max_files,
        )

        vs = finding.get("variant_search") or {}
        if vs.get("truncated"):
            gaps.append({
                "gap_kind": "soft_cap_truncated",
                "dimension": "variant_search",
                "reason": str(vs.get("reason") or "bounded variant search truncated"),
            })

        # High/Critical confirmed findings: heterogeneous second opinion or single-model reverse challenge
        sev = (finding.get("rating") or {}).get("final_severity")
        if finding.get("verdict") == "confirmed" and sev in SECOND_OPINION_SEVERITIES:
            so = bundle.get("second_opinion")
            if isinstance(so, dict) and so.get("verdict"):
                finding = self.adjudicate_second_opinion(
                    finding,
                    str(so["verdict"]),
                    str(so.get("reason") or "heterogeneous review"),
                    so.get("anchor"),
                )
            elif bundle.get("reverse_challenge_reason"):
                finding["second_opinion"] = {
                    "schema_version": "2.1",
                    "resolution": "reverse_challenge_reviewed",
                    "perspective": "single_model_reverse_challenge",
                    "counter_hypothesis": str(bundle["reverse_challenge_reason"]),
                }

        return {"finding": finding, "gaps": gaps}
