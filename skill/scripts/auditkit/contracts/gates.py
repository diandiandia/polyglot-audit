"""Uniform programmatic G0-G4 gate framework for polyglot-audit v2.1.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.2, §5.3 and SWR21-005:
- `GateEngine.evaluate(run_id, gate, ctx) -> GateVerdict` evaluates G0..G4 uniformly.
- Every gate and check returns `pass | fail | not_applicable`; `not_applicable`
  must always carry an explicit non-empty reason.
- G0 checks three-root isolation, snapshot root hash/mount, exclusion rules/reasons,
  explicit coverage strategy, dual denominators, and three-bucket budget consistency.
- G1 reconciles `plan_scoped_total` original units (excluding `cont:` continuations);
  `unmet_context_units` is the sole actionable blocker while event-level counters
  (skipped ranges / strong-signal unexamined / uncovered_tail overflow) are residual disclosures.
- G2 enforces Verify conservation (`verified_done + quarantined + unverified_on_halt == total`),
  finding semantic integrity, E2 strong anchors, E3 ProveRecord requirement, and
  High/Critical second-opinion completion.
- G3 enforces same-generation report/DB reconciliation and forbids `complete` after `salvaging`.
- G4 enforces Layer B1 secret-literal sanitization and mandatory Layer B2 `portable.json`
  zero-free-text / zero-private-id / nullable-metric compliance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import InvalidInputError
from auditkit.contracts.semantic_validator import semantic_check
from auditkit.contracts.types import GateCheckData, GateResultData

GATE_STATUSES = ("pass", "fail", "not_applicable")
VALID_GATES = ("G0", "G1", "G2", "G3", "G4")


@dataclass
class GateCheck:
    """Single programmatic check within a gate evaluation."""

    check_id: str
    name: str
    status: str
    message: str
    evidence_ref: Optional[str] = None

    def __post_init__(self) -> None:
        if self.status not in GATE_STATUSES:
            raise InvalidInputError(
                f"Gate check '{self.check_id}' has invalid status '{self.status}'; must be one of {list(GATE_STATUSES)}"
            )
        if self.status == "not_applicable" and not (self.message or "").strip():
            raise InvalidInputError(
                f"Gate check '{self.check_id}' is not_applicable and must provide a reason in message"
            )

    def to_dict(self) -> GateCheckData:
        d: GateCheckData = {
            "check_id": self.check_id,
            "name": self.name,
            "status": self.status,
            "message": self.message,
        }
        if self.evidence_ref:
            d["evidence_ref"] = self.evidence_ref
        return d


@dataclass
class GateVerdict:
    """Aggregated result of evaluating one gate (G0..G4)."""

    gate_id: str
    status: str
    checks: List[GateCheck] = field(default_factory=list)
    revision: int = 0
    reason: Optional[str] = None
    evidence_refs: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.gate_id not in VALID_GATES:
            raise InvalidInputError(f"Unknown gate '{self.gate_id}'; must be one of {list(VALID_GATES)}")
        if self.status not in GATE_STATUSES:
            raise InvalidInputError(
                f"Gate '{self.gate_id}' has invalid status '{self.status}'; must be one of {list(GATE_STATUSES)}"
            )
        if self.status == "not_applicable" and not (self.reason or "").strip():
            raise InvalidInputError(
                f"Gate '{self.gate_id}' is not_applicable and must carry an explicit non-empty reason"
            )
        if not self.evidence_refs:
            self.evidence_refs = [c.evidence_ref for c in self.checks if c.evidence_ref]

    def to_dict(self) -> GateResultData:
        d: GateResultData = {
            "gate_id": self.gate_id,
            "status": self.status,
            "checks": [c.to_dict() for c in self.checks],
            "revision": self.revision,
        }
        if self.reason:
            d["reason"] = self.reason
        if self.evidence_refs:
            d["evidence_refs"] = list(self.evidence_refs)
        return d


GateResult = GateVerdict


def _is_continuation_unit(unit: Dict[str, Any]) -> bool:
    uid = str(unit.get("unit_id") or "")
    return (
        uid.startswith("cont:")
        or unit.get("batch_kind") == "continuation"
        or bool(unit.get("parent_unit_id"))
    )


def classify_overflow_payload(payload: Any) -> str:
    """Classify a packet/hunter overflow gap payload (`RUN-LESSONS sf-004`).

    Returns "uncovered_tail" (a real coverage hole: ranges dropped by the
    depth/per-unit cap or left unsplittable) or "queued_followup" (the split
    succeeded and the tail became real queued continuation tasks).

    New events carry an explicit `disposition` written at record time; legacy
    ledgers fall back to the reason-string shapes emitted by PacketBuilder and
    _enqueue_leftover_ranges, defaulting to the conservative hole verdict.
    """
    if isinstance(payload, dict):
        disp = payload.get("disposition")
        if disp in ("queued_followup", "uncovered_tail"):
            return str(disp)
        reason = str(payload.get("reason") or "")
    else:
        reason = str(payload or "")
    if "split into chunk" in reason:
        return "queued_followup"
    if "cap " in reason and ("reached" in reason or "stay uncovered" in reason):
        return "uncovered_tail"
    if "depth cap" in reason:
        return "uncovered_tail"
    return "uncovered_tail"


class GateEngine:
    """Programmatic G0-G4 gate evaluator returning uniform `GateVerdict` instances."""

    def evaluate(self, run_id: str, gate: str, ctx: Dict[str, Any]) -> GateVerdict:
        """Evaluate gate `G0..G4` for `run_id` using structured context `ctx`."""
        if gate not in VALID_GATES:
            raise InvalidInputError(f"Invalid gate '{gate}'; expected one of {list(VALID_GATES)}")
        revision = int(ctx.get("revision", 0))
        if gate == "G0":
            return self._eval_g0(run_id, ctx, revision)
        if gate == "G1":
            return self._eval_g1(run_id, ctx, revision)
        if gate == "G2":
            return self._eval_g2(run_id, ctx, revision)
        if gate == "G3":
            return self._eval_g3(run_id, ctx, revision)
        return self._eval_g4(run_id, ctx, revision)

    def _eval_g0(self, run_id: str, ctx: Dict[str, Any], revision: int) -> GateVerdict:
        checks: List[GateCheck] = []
        manifest = ctx.get("manifest")
        plan = ctx.get("plan")
        three_roots_ok = bool(ctx.get("three_roots_verified", False))

        if three_roots_ok:
            checks.append(GateCheck("G0-0", "Three-Root Isolation", "pass", "Run dir isolated from target and skill", run_id))
        else:
            checks.append(GateCheck("G0-0", "Three-Root Isolation", "fail", "Run dir violates or omitted three-root separation check"))

        if not isinstance(manifest, dict):
            checks.append(GateCheck("G0-1", "Snapshot Manifest", "fail", "Missing snapshot manifest"))
            return GateVerdict("G0", "fail", checks, revision, "Missing snapshot manifest")

        root_hash = str(manifest.get("root_hash") or "")
        if len(root_hash) == 64:
            checks.append(GateCheck("G0-1", "Snapshot Root Hash", "pass", f"Valid sha256 root_hash {root_hash[:8]}...", root_hash))
        else:
            checks.append(GateCheck("G0-1", "Snapshot Root Hash", "fail", f"Invalid snapshot root_hash '{root_hash}'"))

        mount_info = manifest.get("mount_info")
        if isinstance(mount_info, dict) and mount_info.get("mode") in ("reflink", "hardlink", "copy"):
            if mount_info.get("readonly_verified", False) or mount_info.get("mode") in ("reflink", "copy"):
                checks.append(
                    GateCheck(
                        "G0-1b",
                        "Shared Mount Integrity",
                        "pass",
                        f"Shared mount verified via {mount_info.get('mode')}",
                        manifest.get("snapshot_id"),
                    )
                )
            else:
                checks.append(
                    GateCheck("G0-1b", "Shared Mount Integrity", "fail", "Shared hardlink mount failed read-only check")
                )

        excluded = manifest.get("excluded") or []
        bad_exclusions = [
            e.get("path", "?")
            for e in excluded
            if isinstance(e, dict) and (not e.get("reason") or ("rule" in e and not e.get("rule")))
        ]
        # In v2.1 G0 requires explicit rule + reason when exclusion entries exist
        missing_rule = [e.get("path", "?") for e in excluded if isinstance(e, dict) and not e.get("rule")]
        if bad_exclusions or missing_rule:
            checks.append(
                GateCheck(
                    "G0-2",
                    "Exclusion Rules",
                    "fail",
                    f"Exclusions missing rule/reason: {(bad_exclusions or missing_rule)[:5]}",
                )
            )
        else:
            checks.append(GateCheck("G0-2", "Exclusion Rules", "pass", f"All {len(excluded)} exclusions record rule and reason"))

        strategy = ctx.get("coverage_strategy") or (plan.get("coverage_strategy") if isinstance(plan, dict) else None)
        if strategy in ("exhaustive", "tiered"):
            checks.append(GateCheck("G0-3", "Coverage Strategy", "pass", f"Explicit coverage strategy: {strategy}"))
        else:
            checks.append(GateCheck("G0-3", "Coverage Strategy", "fail", f"Invalid or missing coverage_strategy '{strategy}'"))

        files = manifest.get("files") or []
        denoms = manifest.get("denominators") or {}
        snap_total = denoms.get("snapshot_total", len(files))
        scoped_total = ctx.get("plan_scoped_files", denoms.get("plan_scoped_total", len(files)))
        if files and isinstance(plan, dict) and "units" in plan and scoped_total <= snap_total:
            checks.append(
                GateCheck(
                    "G0-4",
                    "Plan & Dual Denominators",
                    "pass",
                    f"plan_scoped_total={scoped_total} files <= snapshot_total={snap_total} files; units={len(plan['units'])}",
                )
            )
        else:
            checks.append(
                GateCheck(
                    "G0-4",
                    "Plan & Dual Denominators",
                    "fail",
                    f"Invalid files/plan/denominators (files={len(files)}, scoped={scoped_total}, snap={snap_total})",
                )
            )

        buckets = ctx.get("buckets")
        if isinstance(buckets, dict):
            b1 = buckets.get("bucket_1_hunt", {})
            b2 = buckets.get("bucket_2_verify", {})
            b3 = buckets.get("bucket_3_escalate", {})
            if min(int(b1.get("limit", -1)), int(b2.get("limit", -1)), int(b3.get("limit", -1))) >= 0:
                checks.append(
                    GateCheck(
                        "G0-5",
                        "Three-Bucket Budget",
                        "pass",
                        f"Buckets consistent (B1={b1.get('limit')}, B2={b2.get('limit')}, B3={b3.get('limit')})",
                    )
                )
            else:
                checks.append(GateCheck("G0-5", "Three-Bucket Budget", "fail", "Invalid negative/missing bucket limit"))
        else:
            # Fail-closed (SDR21-005): a missing budget context must not silently
            # skip the three-bucket consistency clause.
            checks.append(GateCheck("G0-5", "Three-Bucket Budget", "fail", "Budget context (buckets) missing from gate input"))

        status = "pass" if all(c.status in ("pass", "not_applicable") for c in checks) else "fail"
        reason = None if status == "pass" else "; ".join(c.message for c in checks if c.status == "fail")
        return GateVerdict("G0", status, checks, revision, reason)

    def _eval_g1(self, run_id: str, ctx: Dict[str, Any], revision: int) -> GateVerdict:
        checks: List[GateCheck] = []
        plan_units = ctx.get("plan_units")
        if isinstance(plan_units, list):
            original_units = [u for u in plan_units if isinstance(u, dict) and not _is_continuation_unit(u)]
            raw_completed_ids = ctx.get("completed_unit_ids")
            completed_ids = set(raw_completed_ids or [])
            total_units = len(original_units)
            if raw_completed_ids is not None:
                completed_units = sum(1 for u in original_units if u.get("unit_id") in completed_ids)
            else:
                completed_units = int(ctx.get("completed_units", 0))
        else:
            total_units = int(ctx.get("total_units", 0))
            completed_units = int(ctx.get("completed_units", 0))

        if total_units > 0 and completed_units >= total_units:
            checks.append(
                GateCheck(
                    "G1-1",
                    "Original Unit Completeness",
                    "pass",
                    f"All {total_units} plan_scoped original units processed (excluding continuations)",
                )
            )
        elif ctx.get("queue_drained"):
            # RUN-LESSONS D3b (2026-12-15): a unit whose tasks all reached
            # terminal states but whose coverage still has gaps has those
            # gaps in the single-predicate unmet book (same source as
            # patch-holes); with the queue fully drained there is no
            # in-run consumer left, so unit incompleteness is an accounted
            # residual — G1-2 still blocks while the unmet book is
            # non-empty, so nothing silently passes.
            checks.append(
                GateCheck(
                    "G1-1",
                    "Original Unit Completeness",
                    "pass",
                    (
                        f"Residual-pass: {completed_units}/{total_units} original units fully processed; "
                        "queue drained — remaining units' uncovered ranges are accounted in the "
                        "unmet-context book (complete-with-residual)"
                    ),
                )
            )
        else:
            checks.append(
                GateCheck(
                    "G1-1",
                    "Original Unit Completeness",
                    "fail",
                    f"Incomplete original planned units: {completed_units}/{total_units}",
                )
            )

        skipped = ctx.get("unresolved_skipped_ranges") or ctx.get("skipped_ranges") or []
        unmet_context_units = ctx.get("unmet_context_units") or []
        # Taxonomy (`RUN-LESSONS sf-004`): overflow records split into
        # "uncovered_tail" (ranges dropped by caps) vs "queued_followup"
        # (split succeeded, tail became queued continuations -- bookkeeping).
        overflows = ctx.get("overflow_records") or []
        overflow_holes = ctx.get("overflow_holes")
        if overflow_holes is None:
            overflow_holes = [o for o in overflows if classify_overflow_payload(o) == "uncovered_tail"]
        unexamined_blockers = ctx.get("unexamined_blockers")
        if unexamined_blockers is None:
            # Legacy ctx shape: preserve the old blocking behavior.
            unexamined_blockers = ctx.get("unexamined_categories") or []
        declared_scope = int(ctx.get("declared_scope_categories", len(unexamined_blockers)))
        bookkeeping = int(ctx.get("overflow_bookkeeping", len(overflows) - len(overflow_holes)))

        # RUN-LESSONS D3b (2026-12-15, three-run evidence): the ACTIONABLE
        # book is the single-predicate unmet set -- the same computation
        # patch-holes consumes, so a non-empty book always has an in-run
        # consumer and must block `complete`. The event-level counters
        # (skipped_ranges declarations, uncovered-tail overflow,
        # strong-signal unexamined categories) have NO in-run consumer:
        # their range truth lives in the unmet book / they are inherently
        # unconsumable, and blocking `complete` forever on them made three
        # real converged runs permanently incomplete (one gen-2 run: 911
        # overflow + 300 strong-signal + 38 skipped declarations with the
        # queue drained and budgets settled). They are DISCLOSED
        # residuals: the pass message names every count, the finalize
        # receipt carries `complete_residual`, and the report first screen
        # renders the same numbers. (D2-B adds bounded depth-1 followups for
        # overflow and unpaired sink_probe; caps/exhaustion remain D3b residual.)
        if unmet_context_units:
            checks.append(
                GateCheck(
                    "G1-2",
                    "Analysis Gaps & Overflow",
                    "fail",
                    (
                        f"Actionable coverage book non-empty: unmet_context_units={len(unmet_context_units)} "
                        f"(consumable via resume --patch-holes); disclosed residual: "
                        f"skipped_ranges={len(skipped)}, uncovered_tail_overflow={len(overflow_holes)}, "
                        f"unexamined_blockers={len(unexamined_blockers)}; "
                        f"declared_scope_categories={declared_scope}, "
                        f"queued_followup_overflow={bookkeeping}"
                    ),
                )
            )
        else:
            checks.append(
                GateCheck(
                    "G1-2",
                    "Analysis Gaps & Overflow",
                    "pass",
                    (
                        "Actionable coverage book exhausted (unmet_context_units=0); "
                        "complete-with-residual, structural residual disclosed: "
                        f"skipped_ranges={len(skipped)}, uncovered_tail_overflow={len(overflow_holes)}, "
                        f"unexamined_blockers={len(unexamined_blockers)}; "
                        f"declared_scope_categories={declared_scope}, "
                        f"queued_followup_overflow={bookkeeping}"
                    ),
                )
            )

        status = "pass" if all(c.status in ("pass", "not_applicable") for c in checks) else "fail"
        reason = None if status == "pass" else "; ".join(c.message for c in checks if c.status == "fail")
        return GateVerdict("G1", status, checks, revision, reason)

    def _eval_g2(self, run_id: str, ctx: Dict[str, Any], revision: int) -> GateVerdict:
        checks: List[GateCheck] = []
        total_verify = ctx.get("total_verify_tasks")
        verified_done = ctx.get("verified_done")
        quarantined = ctx.get("quarantined_verify", ctx.get("quarantined", 0))
        unverified_halt = ctx.get("unverified_on_halt", 0)
        in_flight = ctx.get("in_flight_tasks", 0)

        if total_verify is not None and verified_done is not None:
            lhs = int(verified_done) + int(quarantined) + int(unverified_halt)
            if lhs == int(total_verify) and int(in_flight) == 0 and int(unverified_halt) == 0:
                checks.append(
                    GateCheck(
                        "G2-0",
                        "Verify Task Conservation",
                        "pass",
                        f"Verify conserved: {verified_done} done + {quarantined} quarantined == {total_verify}, in_flight=0",
                    )
                )
            else:
                checks.append(
                    GateCheck(
                        "G2-0",
                        "Verify Task Conservation",
                        "fail",
                        (
                            f"Verify conservation/halt check failed: done={verified_done}, quarantined={quarantined}, "
                            f"unverified_on_halt={unverified_halt}, in_flight={in_flight}, total={total_verify}"
                        ),
                    )
                )
        elif ctx.get("submitted_tasks") is not None and ctx.get("dispatched_tasks") is not None:
            submitted = int(ctx["submitted_tasks"])
            dispatched = int(ctx["dispatched_tasks"])
            lost = dispatched - submitted - int(in_flight)
            if lost <= 0:
                checks.append(
                    GateCheck("G2-0", "Task Result Reconciliation", "pass", f"{submitted}/{dispatched} accounted for")
                )
            else:
                checks.append(
                    GateCheck("G2-0", "Task Result Reconciliation", "fail", f"{lost} dispatched task(s) lost")
                )
        else:
            checks.append(
                GateCheck(
                    "G2-0",
                    "Verify Task Conservation",
                    "fail",
                    "Missing verify/task reconciliation counts (total_verify_tasks/verified_done or dispatched/submitted)",
                )
            )

        findings = ctx.get("findings") or []
        sem_ctx = {
            "manifest": ctx.get("manifest"),
            "current_run_id": run_id or ctx.get("current_run_id"),
            "snapshot_root": ctx.get("snapshot_root"),
            "file_reader": ctx.get("file_reader"),
            "run_dir": ctx.get("run_dir"),
            "prove_exists_fn": ctx.get("prove_exists_fn"),
        }
        semantic_failures = 0
        second_opinion_failures = 0
        require_second_opinion = ctx.get("require_second_opinion", True)

        for f in findings:
            fid = f.get("finding_id", "?") if isinstance(f, dict) else "?"
            violations = semantic_check("finding", f, sem_ctx)
            if violations:
                semantic_failures += 1
                checks.append(GateCheck("G2-1", f"Finding {fid}", "fail", str(violations[0]), str(fid)))
            if isinstance(f, dict) and require_second_opinion and f.get("verdict") == "confirmed":
                sev = ((f.get("rating") or {}).get("final_severity")) or ((f.get("rating") or {}).get("calculated_severity"))
                if sev in ("High", "Critical"):
                    so = f.get("second_opinion") or {}
                    resolution = so.get("resolution") if isinstance(so, dict) else None
                    so_ok = isinstance(so, dict) and resolution != "conflict_demoted" and (
                        so.get("status") in ("completed", "verified", "done")
                        or resolution in ("corroborated", "reverse_challenge_reviewed")
                    )
                    if not so_ok:
                        second_opinion_failures += 1
                        checks.append(
                            GateCheck(
                                "G2-2",
                                f"Second Opinion {fid}",
                                "fail",
                                f"Confirmed {sev} finding '{fid}' missing completed second_opinion adjudication",
                                str(fid),
                            )
                        )

        if semantic_failures == 0:
            checks.append(GateCheck("G2-1", "Finding Semantic Integrity", "pass", f"All {len(findings)} findings valid"))
        if second_opinion_failures == 0:
            checks.append(GateCheck("G2-2", "High/Critical Second Opinion", "pass", "Second opinion requirements satisfied"))

        status = "pass" if all(c.status in ("pass", "not_applicable") for c in checks) else "fail"
        reason = None if status == "pass" else "; ".join(c.message for c in checks if c.status == "fail")
        return GateVerdict("G2", status, checks, revision, reason)

    def _eval_g3(self, run_id: str, ctx: Dict[str, Any], revision: int) -> GateVerdict:
        checks: List[GateCheck] = []
        # Fail-closed fact extraction (ex-review finding): a MISSING ledger-side
        # fact must never fall back to the report-side value (or 0==0) — that
        # turned G3-1 into a constant pass. Absent facts are an explicit fail.
        _fact_keys = (
            "report_findings_count",
            "db_findings_count",
            "generation_id",
            "db_generation_id",
            "db_revision",
        )
        missing = [k for k in _fact_keys if ctx.get(k) is None]
        if missing:
            checks.append(
                GateCheck(
                    "G3-1",
                    "Report/Ledger Same-Gen Reconciliation",
                    "fail",
                    f"Gate context missing ledger-side facts (fail-closed): {', '.join(missing)}",
                )
            )
            status = "fail"
            reason = "; ".join(c.message for c in checks if c.status == "fail")
            return GateVerdict("G3", status, checks, revision, reason)
        report_count = int(ctx["report_findings_count"])
        db_count = int(ctx["db_findings_count"])
        generation_id = ctx["generation_id"]
        db_generation_id = ctx["db_generation_id"]
        db_revision = int(ctx["db_revision"])

        if report_count == db_count and generation_id == db_generation_id and int(db_revision) == revision:
            checks.append(
                GateCheck(
                    "G3-1",
                    "Report/Ledger Same-Gen Reconciliation",
                    "pass",
                    f"Reconciled {db_count} findings at generation={generation_id}, revision={revision}",
                    str(generation_id),
                )
            )
        else:
            checks.append(
                GateCheck(
                    "G3-1",
                    "Report/Ledger Same-Gen Reconciliation",
                    "fail",
                    (
                        f"Mismatch: report_count={report_count}/db={db_count}, "
                        f"gen={generation_id}/{db_generation_id}, rev={revision}/{db_revision}"
                    ),
                )
            )

        gen_valid = False
        if generation_id is not None and str(generation_id) != "":
            if isinstance(generation_id, bool):
                gen_valid = False
            elif isinstance(generation_id, int):
                gen_valid = generation_id > 0
            else:
                sgen = str(generation_id).strip()
                gen_valid = sgen != "0" and bool(sgen)
        if gen_valid:
            checks.append(GateCheck("G3-2", "Generation Identifier", "pass", f"Generation id={generation_id}", str(generation_id)))
        else:
            checks.append(GateCheck("G3-2", "Generation Identifier", "fail", f"Missing or zero report_generation_id ({generation_id!r})"))

        salvaged = bool(ctx.get("salvaged_from_corrupt", False))
        target_terminal = ctx.get("target_terminal")
        if salvaged and target_terminal == "complete":
            checks.append(
                GateCheck(
                    "G3-3",
                    "Salvaged Integrity Restriction",
                    "fail",
                    "Run recovered via salvaging (salvaged_from_corrupt=true) is forbidden from terminal 'complete'",
                )
            )
        else:
            checks.append(
                GateCheck(
                    "G3-3",
                    "Salvaged Integrity Restriction",
                    "pass",
                    "Salvage/complete constraint respected",
                )
            )

        status = "pass" if all(c.status in ("pass", "not_applicable") for c in checks) else "fail"
        reason = None if status == "pass" else "; ".join(c.message for c in checks if c.status == "fail")
        return GateVerdict("G3", status, checks, revision, reason)

    def _eval_g4(self, run_id: str, ctx: Dict[str, Any], revision: int) -> GateVerdict:
        checks: List[GateCheck] = []
        revision_consistent = bool(ctx.get("revision_consistent", False))
        export_sanitized_b1 = bool(ctx.get("export_sanitized_b1", ctx.get("export_sanitized", False)))
        export_sanitized_b2 = bool(ctx.get("export_sanitized_b2", ctx.get("export_sanitized", False)))
        portable_present = bool(ctx.get("portable_present", False))
        skill_review_present = bool(ctx.get("skill_review_present", False))

        portable_doc = ctx.get("portable_doc")
        if isinstance(portable_doc, dict) and "revision" in portable_doc:
            try:
                if int(portable_doc["revision"]) != int(revision):
                    revision_consistent = False
            except (TypeError, ValueError):
                revision_consistent = False
        if revision_consistent:
            checks.append(GateCheck("G4-1", "Revision & Artifacts Consistency", "pass", f"Revision {revision} reconciled"))
        else:
            checks.append(GateCheck("G4-1", "Revision & Artifacts Consistency", "fail", "Revision/artifact mismatch"))

        if skill_review_present and portable_present:
            checks.append(GateCheck("G4-2", "Layer B1/B2 Skill Review Presence", "pass", "SKILL-REVIEW.md and portable.json staged"))
        else:
            checks.append(
                GateCheck(
                    "G4-2",
                    "Layer B1/B2 Skill Review Presence",
                    "fail",
                    f"Missing mandatory self-review artifacts (skill_review={skill_review_present}, portable={portable_present})",
                )
            )

        if export_sanitized_b1:
            checks.append(GateCheck("G4-3", "Layer B1 Secret-Literal Masking", "pass", "Layer B1 free of raw secret literals"))
        else:
            checks.append(GateCheck("G4-3", "Layer B1 Secret-Literal Masking", "fail", "Raw secret literal leaked in Layer B1"))

        portable_locked_ok = isinstance(portable_doc, dict) and portable_doc.get("export_locked") is True
        if export_sanitized_b2 and portable_locked_ok:
            checks.append(
                GateCheck("G4-4", "Layer B2 Portable Anonymous Boundary", "pass", "portable.json sanitized and export_locked=true")
            )
        else:
            checks.append(
                GateCheck(
                    "G4-4",
                    "Layer B2 Portable Anonymous Boundary",
                    "fail",
                    f"Layer B2 portable boundary failed (sanitized={export_sanitized_b2}, locked={portable_locked_ok})",
                )
            )

        status = "pass" if all(c.status in ("pass", "not_applicable") for c in checks) else "fail"
        reason = None if status == "pass" else "; ".join(c.message for c in checks if c.status == "fail")
        return GateVerdict("G4", status, checks, revision, reason)

