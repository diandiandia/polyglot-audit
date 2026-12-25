"""Multi-report atomic generator and Skill self-review renderer.

Implements DSR-034 / DSR-035 / DSR-036 / DSR-044 / DSR-045 / DSR-067 / DSR-068 /
DSR-069 / DSR-070 / DSR-071 / SD-08 / SD-11 / SWR-010 / SWR-012 / SWR-014 / SWR-016:
- Atomic publishing under a single report_generation_id: every payload is
  rendered and staged to a temporary file first; only after ALL stage writes
  succeed and every staged file is verified to carry the generation id are the
  final names replaced. The replacement tail is replace-only and kept short,
  so an interrupted generation can never publish a mixed half-new/half-old
  report directory (DSR-036).
- Every output medium (Markdown, JSON, CSV) passes through the secret masker
  before it touches disk (DSR-069 / SWR-010).
- Findings-first presentation in REPORT.md with per-finding provenance and
  audit-trail traceability down to candidate/attempt anchors (DSR-035).
- NEEDS-VALIDATION.md renders three kinds of pending work: needs_validation /
  unverified findings (DSR-066), unconnected half-chains reconciled from the
  event ledger (SR-005 / DSR-058), and unverified candidates with their
  reasons.
- Minimal i18n: zh/en label tables, ``en`` default, unknown language falls
  back to ``zh`` and the fallback is recorded (DSR-068 / SWR-012).
- The portable skill-review JSON export (skill-review/portable.json) is
  always generated on finalize, strictly whitelist-only, and export-locked
  by default (`export_locked: true`, SDR21-008/037); the local
  skill-review/SKILL-REVIEW.md is always written. Design §10.1 keeps the
  skill self-review in its own dossier directory — report/ holds only the
  §9.3 report set.
- Standard library only.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-010  确认发现报告呈现 source/sink/证据链/修复建议；凭据值不得出现在报告
#   绑定实现: DSR-035, DSR-069
# SWR-012  主报告、结果、未决、覆盖、轨迹、成本与终态渲染；中断/预算耗尽输出不完整报告
#   绑定实现: DSR-035, DSR-036, DSR-068
# SWR-013  卷宗保留到任务、提示、结果、快照摘要的追溯关系；报告双向可追踪
#   绑定实现: DSR-035, DSR-036
# SWR-014  每次可结束运行生成本地 Skill 自审；数据不可得标明原因，不得当零处理
#   绑定实现: DSR-044, DSR-070, DSR-071
# SWR-016  可移植自审导出仅含白名单枚举/统计字段，默认关闭
#   绑定实现: DSR-045
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import csv
import datetime
import hashlib
import io
import json
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from auditkit.contracts.errors import InvalidInputError, StorageError
from auditkit.contracts.gates import GateEngine
from auditkit.contracts.semantic_validator import URGENCY_ORDER
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.db import SKILL_VERSION
from auditkit.reporting.i18n import DEFAULT_LANGUAGE, ReportLanguage
from auditkit.reporting.secret_masker import (
    SecretMasker,
    mask_csv_text,
    mask_json_text,
    mask_secrets,
)
from auditkit.reporting.self_review import SelfReview

DEFAULT_INLINE_BODY_MAX_BYTES = 16 * 1024
DEFAULT_MAIN_REPORT_MAX_BYTES = 512 * 1024

# DSR-045 / SWR-016: whitelist for the portable skill-review JSON export.
# Anything outside these key sets must be rejected, never silently exported.
# V2.1 schema (dossier_export.schema.json #/$defs/portable_review): replaces
# the legacy run_summary/anomaly_categories structure with structured
# languages/metrics/findings_summary/coverage/injection_alerts fields.
SKILL_REVIEW_EXPORT_ALLOWED_ROOT_KEYS = {
    "schema_version",
    "export_kind",
    "run_id_digest",
    "skill_version",
    "knowledge_version",
    "report_generation_id",
    "revision",
    "salvaged_from_corrupt",
    "export_locked",
    "languages",
    "metrics",
    "findings_summary",
    "coverage",
    "injection_alerts",
}
# language_stat item keys (dossier_export.schema.json #/$defs/language_stat)
SKILL_REVIEW_EXPORT_LANGUAGE_STAT_KEYS = {
    "language",
    "fidelity",
    "unit_count",
    "candidate_count",
    "confirmed_count",
}
SKILL_REVIEW_EXPORT_LANGUAGE_STAT_FIDELITIES = {"ast_exact", "tool_assisted", "heuristic_regex"}
# injection_alert item keys (dossier_export.schema.json #/$defs/portable_review)
SKILL_REVIEW_EXPORT_INJECTION_ALERT_KEYS = {"rule_id", "count"}


class ReportGenerator:
    """Renders and atomically publishes all audit deliverables."""

    def __init__(
        self,
        run_id: str,
        snapshot_id: str,
        run_state: str,
        artifact_manager: ArtifactManager,
        report_language: str = DEFAULT_LANGUAGE,
        *,
        salvaged_from_corrupt: bool = False,
        report_generation_id: int = 1,
        knowledge_version: str = "2.1.0",
        revision: int = 0,
    ) -> None:
        """Bind one generation to a run state and resolved report language.

        Requirements: SWR21-024(状态与防伪造), SWR-012 / DSR-068
        """
        self.run_id = run_id
        self.snapshot_id = snapshot_id
        self.salvaged_from_corrupt = bool(salvaged_from_corrupt) or (run_state == "salvaged_from_corrupt")
        self.run_state = "incomplete" if (salvaged_from_corrupt and run_state == "complete") else run_state
        self.artifacts = artifact_manager
        self.report_generation_id = int(report_generation_id)
        self.knowledge_version = str(knowledge_version or "2.1.0")
        self.revision = max(0, int(revision or 0))
        # DSR-068: language resolution with recorded fallback.
        self.report_language = report_language
        self._lang = ReportLanguage(report_language)
        self._masker = SecretMasker()

    # ------------------------------------------------------------------ API
    def generate_all(
        self,
        findings: List[Dict[str, Any]],
        coverage_summary: Dict[str, Any],
        cost_metrics: Dict[str, Any],
        events: List[Dict[str, Any]],
        anomalies: Optional[List[Dict[str, Any]]] = None,
        self_review_inputs: Optional[Dict[str, Any]] = None,
        *,
        salvaged_from_corrupt: Optional[bool] = None,
        inline_body_max_bytes: int = DEFAULT_INLINE_BODY_MAX_BYTES,
        lessons_md: Optional[str] = None,
    ) -> str:
        """Render all reports atomically and return generation ID.

        Writes ALL Layer B1 deliverables (``report/*``, ``skill-review/SKILL-REVIEW.md``)
        and sanitized Layer B2 ``skill-review/portable.json`` (always persisted with
        ``export_locked=True`` per SYSTEM_DESIGN_V2_1.md §3.1/§3.4).
        """
        generation_id = f"gen-{uuid.uuid4().hex[:8]}"
        self.stage_and_publish(
            self.report_generation_id,
            generation_id=generation_id,
            findings=findings,
            coverage_summary=coverage_summary,
            cost_metrics=cost_metrics,
            events=events,
            anomalies=anomalies,
            self_review_inputs=self_review_inputs,
            salvaged_from_corrupt=salvaged_from_corrupt,
            inline_body_max_bytes=inline_body_max_bytes,
            lessons_md=lessons_md,
        )
        return generation_id

    def stage_and_publish(
        self,
        generation: int | str,
        *,
        generation_id: Optional[str] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        coverage_summary: Optional[Dict[str, Any]] = None,
        cost_metrics: Optional[Dict[str, Any]] = None,
        events: Optional[List[Dict[str, Any]]] = None,
        anomalies: Optional[List[Dict[str, Any]]] = None,
        self_review_inputs: Optional[Dict[str, Any]] = None,
        gate_engine: Optional[GateEngine] = None,
        gate_context: Optional[Dict[str, Any]] = None,
        salvaged_from_corrupt: Optional[bool] = None,
        inline_body_max_bytes: int = DEFAULT_INLINE_BODY_MAX_BYTES,
        lessons_md: Optional[str] = None,
        capabilities: Optional[Dict[str, Any]] = None,
        extra_payloads: Optional[List[Tuple[str, str, bool, bytes]]] = None,
    ) -> Dict[str, Any]:
        """Follow §5.3 causal sequence (SWR21-024):
        1. Evaluate G1–G2 & enforce salvaged_from_corrupt != complete
        2. Build all Layer B1 deliverables + mandatory Layer B2 portable.json
        3. Stage Phase A (fsync) & Phase B (marker check)
        4. Evaluate G3–G4 on staged outputs; abort without touching old generation on fail
        5. Phase C atomic os.replace + idempotent ArtifactManager registration

        Compatibility note: `AuditAppService.finalize()` uses the two-phase
        `stage_for_finalize()` + `commit_staged()` hooks directly; this wrapper
        is retained for existing reporting callers/tests until V2.2 removal.
        """
        if isinstance(generation, int):
            rep_gen_num = generation
            gen_marker = generation_id or f"gen-{rep_gen_num:08d}"
        else:
            rep_gen_num = self.report_generation_id
            gen_marker = generation_id or str(generation)

        salvaged = (
            self.salvaged_from_corrupt
            if salvaged_from_corrupt is None
            else (bool(salvaged_from_corrupt) or self.salvaged_from_corrupt or self.run_state == "salvaged_from_corrupt")
        )
        if salvaged and self.run_state == "complete":
            raise InvalidInputError(
                "salvaged_from_corrupt run is forbidden from declaring terminal 'complete'",
                details={"run_state": self.run_state, "salvaged_from_corrupt": True},
            )

        findings_list = list(findings or [])
        cov_sum = dict(coverage_summary or {})
        cost_met = dict(cost_metrics or {})
        events_list = list(events or [])

        # Step 1: Optional G1-G2 pre-staging verdict evaluation when caller supplies gate_context
        engine = gate_engine
        if gate_context is not None:
            engine = engine or GateEngine()
            gctx = dict(gate_context)
            gctx.setdefault("salvaged_from_corrupt", salvaged)
            gctx.setdefault("target_terminal", self.run_state)
            g1 = engine.evaluate(self.run_id, "G1", gctx)
            g2 = engine.evaluate(self.run_id, "G2", gctx)
            if self.run_state == "complete" and (g1.status == "fail" or g2.status == "fail"):
                raise StorageError(
                    f"Pre-publish gate blocked 'complete': G1={g1.status} ({g1.reason}) G2={g2.status} ({g2.reason})"
                )

        # Compute full SelfReview metrics (including SLOs, by_fidelity, injection alerts, Layer B2)
        sr_inputs = dict(self_review_inputs) if self_review_inputs is not None else None
        sr = SelfReview(sr_inputs)
        if anomalies is None:
            anomalies_list = sr.collect()
        else:
            anomalies_list = list(anomalies)

        untrusted_texts = list((self_review_inputs or {}).get("untrusted_derived_texts") or [])
        fidelity_stats_in = (self_review_inputs or {}).get("by_fidelity")
        sk_review_doc, portable_b2 = sr.metrics(
            run_id=self.run_id,
            generation_id=gen_marker,
            run_state=self.run_state,
            coverage_summary=cov_sum,
            cost_metrics=cost_met,
            findings=findings_list,
            events=events_list,
            untrusted_derived_texts=untrusted_texts or None,
            fidelity_stats=fidelity_stats_in,
            protocol_overhead_inputs=(self_review_inputs or {}).get("protocol_overhead_inputs"),
            empty_receipt_bytes=(self_review_inputs or {}).get("empty_receipt_bytes"),
        )
        if anomalies is None and sk_review_doc.get("anomalies"):
            anomalies_list = sk_review_doc["anomalies"]

        payloads = self._build_payloads(
            findings_list,
            cov_sum,
            cost_met,
            events_list,
            anomalies_list,
            gen_marker,
            portable_b2=portable_b2,
            sk_review_doc=sk_review_doc,
            inline_body_max_bytes=inline_body_max_bytes,
            capabilities=capabilities,
            salvaged=salvaged,
            lessons_md=lessons_md,
            report_generation_id=rep_gen_num,
        )
        # Layer A dossier records join the SAME staging and therefore the SAME
        # single-transaction commit (`A2`): they are no longer published before
        # the gates -- a G3/G4 rejection leaves nothing on disk.
        if extra_payloads:
            payloads.extend(tuple(p) for p in extra_payloads)
            from auditkit.contracts.schema_validator import SchemaValidator, load_schema

            for _p_kind, p_rel, _, p_content in payloads:
                if p_rel == "candidates/chain-export.json":
                    doc = json.loads(p_content.decode("utf-8"))
                    violations = SchemaValidator(load_schema("dossier_export")).validate(doc)
                    if violations:
                        raise StorageError(
                            f"staged layer-A payload {p_rel} violates dossier_export schema: "
                            f"{'; '.join(str(v) for v in violations[:3])}"
                        )

        # Evaluate G3-G4 BEFORE atomic replace when gate_context supplied
        b2_clean, b2_errs = self._masker.check_layer_b2_clean(portable_b2, require_export_locked=True)
        if not b2_clean or portable_b2.get("export_locked") is not True:
            raise StorageError(f"G4 Layer B2 boundary violation: {b2_errs or ['export_locked != True']}")

        if gate_context is not None and engine is not None:
            # SDR21-005: G3/G4 facts come from the caller's context and a real
            # Layer B1 scan of the staged payloads — never hardcoded `True`.
            rev_match = int(gate_context.get("db_revision", gate_context.get("revision", 0))) == int(
                gate_context.get("revision", 0)
            )
            gen_match = gate_context.get("db_generation_id", gen_marker) == gate_context.get(
                "generation_id", gen_marker
            )
            revision_consistent = bool(gate_context.get("revision_consistent", rev_match and gen_match))
            g3_ctx = dict(gate_context)
            g3_ctx.update({
                "salvaged_from_corrupt": salvaged,
                "target_terminal": self.run_state,
                "generation_id": gen_marker,
                "revision_consistent": revision_consistent,
            })
            g3 = engine.evaluate(self.run_id, "G3", g3_ctx)
            staged_rels = {rel for _, rel, _, _ in payloads}
            g4_ctx = dict(gate_context)
            g4_ctx.update({
                "revision_consistent": revision_consistent,
                "export_sanitized_b1": self._layer_b1_clean(payloads),
                "export_sanitized_b2": b2_clean,
                "portable_present": "skill-review/portable.json" in staged_rels,
                "skill_review_present": "skill-review/SKILL-REVIEW.md" in staged_rels,
                "portable_doc": portable_b2,
            })
            g4 = engine.evaluate(self.run_id, "G4", g4_ctx)
            if g3.status == "fail" or g4.status == "fail":
                raise StorageError(
                    f"Gate check failed before publish (aborting safely): G3={g3.reason}; G4={g4.reason}"
                )

        self._stage_and_publish(payloads, gen_marker, report_generation_id=rep_gen_num)
        return {
            "generation_id": gen_marker,
            "report_generation_id": rep_gen_num,
            "run_state": self.run_state,
            "salvaged_from_corrupt": salvaged,
            "artifact_paths": [rel for _, rel, _, _ in payloads],
            "portable_b2": portable_b2,
        }

    def stage_for_finalize(
        self,
        generation: int | str,
        *,
        generation_id: Optional[str] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        coverage_summary: Optional[Dict[str, Any]] = None,
        cost_metrics: Optional[Dict[str, Any]] = None,
        events: Optional[List[Dict[str, Any]]] = None,
        anomalies: Optional[List[Dict[str, Any]]] = None,
        self_review_inputs: Optional[Dict[str, Any]] = None,
        salvaged_from_corrupt: Optional[bool] = None,
        inline_body_max_bytes: int = DEFAULT_INLINE_BODY_MAX_BYTES,
        lessons_md: Optional[str] = None,
        capabilities: Optional[Dict[str, Any]] = None,
        extra_payloads: Optional[List[Tuple[str, str, bool, bytes]]] = None,
    ) -> Dict[str, Any]:
        """Build and STAGE all deliverables WITHOUT publishing (SD §5.3 step 2).

        The finalize pipeline evaluates the real G3/G4 gates on the staged
        bytes BEFORE any atomic replace; `commit_staged` publishes only after
        every gate passes, and `cleanup_staged` discards the staging on any
        failure -- the previous完好 generation is never touched.
        """
        if isinstance(generation, int):
            rep_gen_num = generation
            gen_marker = generation_id or f"gen-{rep_gen_num:08d}"
        else:
            rep_gen_num = self.report_generation_id
            gen_marker = generation_id or str(generation)

        salvaged = (
            self.salvaged_from_corrupt
            if salvaged_from_corrupt is None
            else (bool(salvaged_from_corrupt) or self.salvaged_from_corrupt or self.run_state == "salvaged_from_corrupt")
        )
        if salvaged and self.run_state == "complete":
            raise InvalidInputError(
                "salvaged_from_corrupt run is forbidden from declaring terminal 'complete'",
                details={"run_state": self.run_state, "salvaged_from_corrupt": True},
            )

        findings_list = list(findings or [])
        cov_sum = dict(coverage_summary or {})
        cost_met = dict(cost_metrics or {})
        events_list = list(events or [])

        sr_inputs = dict(self_review_inputs) if self_review_inputs is not None else None
        sr = SelfReview(sr_inputs)
        if anomalies is None:
            anomalies_list = sr.collect()
        else:
            anomalies_list = list(anomalies)

        untrusted_texts = list((self_review_inputs or {}).get("untrusted_derived_texts") or [])
        fidelity_stats_in = (self_review_inputs or {}).get("by_fidelity")
        sk_review_doc, portable_b2 = sr.metrics(
            run_id=self.run_id,
            generation_id=gen_marker,
            run_state=self.run_state,
            coverage_summary=cov_sum,
            cost_metrics=cost_met,
            findings=findings_list,
            events=events_list,
            untrusted_derived_texts=untrusted_texts or None,
            fidelity_stats=fidelity_stats_in,
            protocol_overhead_inputs=(self_review_inputs or {}).get("protocol_overhead_inputs"),
            empty_receipt_bytes=(self_review_inputs or {}).get("empty_receipt_bytes"),
        )
        if anomalies is None and sk_review_doc.get("anomalies"):
            anomalies_list = sk_review_doc["anomalies"]

        payloads = self._build_payloads(
            findings_list,
            cov_sum,
            cost_met,
            events_list,
            anomalies_list,
            gen_marker,
            portable_b2=portable_b2,
            sk_review_doc=sk_review_doc,
            inline_body_max_bytes=inline_body_max_bytes,
            capabilities=capabilities,
            lessons_md=lessons_md,
            report_generation_id=rep_gen_num,
            salvaged=salvaged,
        )
        # Layer A dossier records join the SAME staging and therefore the SAME
        # single-transaction commit (`A2`): they are no longer published before
        # the gates -- a G3/G4 rejection leaves nothing on disk.
        if extra_payloads:
            payloads.extend(tuple(p) for p in extra_payloads)
            # B4: layer A payloads staged alongside B1/B2 get the SAME
            # contract enforcement as the explicit export path — an
            # auto-published dossier was previously never schema-checked.
            from auditkit.contracts.schema_validator import SchemaValidator, load_schema

            for _p_kind, p_rel, _, p_content in payloads:
                if p_rel == "candidates/chain-export.json":
                    doc = json.loads(p_content.decode("utf-8"))
                    violations = SchemaValidator(load_schema("dossier_export")).validate(doc)
                    if violations:
                        raise StorageError(
                            f"staged layer-A payload {p_rel} violates dossier_export schema: "
                            f"{'; '.join(str(v) for v in violations[:3])}"
                        )

        b2_clean, b2_errs = self._masker.check_layer_b2_clean(portable_b2, require_export_locked=True)
        if not b2_clean or portable_b2.get("export_locked") is not True:
            raise StorageError(f"G4 Layer B2 boundary violation: {b2_errs or ['export_locked != True']}")

        staged = self._stage_payloads(payloads, gen_marker, rep_gen_num)
        return {
            "staged": staged,
            "payloads": payloads,
            "gen_marker": gen_marker,
            "rep_gen_num": rep_gen_num,
            "portable_b2": portable_b2,
            "b2_clean": b2_clean,
            "salvaged": salvaged,
        }

    def commit_staged(
        self,
        staging: Dict[str, Any],
        *,
        final_state: Optional[str] = None,
        state_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Phase C of the §5.3 pipeline: single-transaction generation commit."""
        self._commit_staged_list(
            staging["staged"],
            staging["gen_marker"],
            staging["rep_gen_num"],
            final_state=final_state,
            state_reason=state_reason,
        )
        return {
            "generation_id": staging["gen_marker"],
            "report_generation_id": staging["rep_gen_num"],
            "artifact_paths": [rel for _, rel, _, _ in staging["payloads"]],
        }

    def cleanup_staged(self, staging: Dict[str, Any]) -> None:
        """Discard staging after a failed gate -- previous generation untouched."""
        self._cleanup_staged(tmp for tmp, _, _, _, _, _ in staging.get("staged") or [])
        gen_marker = staging.get("gen_marker")
        if gen_marker:
            self._remove_generation_dir(gen_marker)

    # ------------------------------------------------------- payload build
    def _build_payloads(
        self,
        findings: List[Dict[str, Any]],
        coverage_summary: Dict[str, Any],
        cost_metrics: Dict[str, Any],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        generation_id: str,
        *,
        portable_b2: Optional[Dict[str, Any]] = None,
        sk_review_doc: Optional[Dict[str, Any]] = None,
        inline_body_max_bytes: int = DEFAULT_INLINE_BODY_MAX_BYTES,
        salvaged: Optional[bool] = None,
        lessons_md: Optional[str] = None,
        report_generation_id: Optional[int] = None,
        capabilities: Optional[Dict[str, Any]] = None,
    ) -> List[Tuple[str, str, bool, bytes]]:
        """Return (kind, rel_path, carries_generation_marker, content) tuples."""
        payloads: List[Tuple[str, str, bool, bytes]] = []
        is_salvaged = self.salvaged_from_corrupt if salvaged is None else bool(salvaged)

        half_chains = self._collect_unpaired_half_chains(events)
        unverified_candidates = [f for f in findings if f.get("verdict") == "unverified"]

        # 1. findings.json — Layer B1 masked recursively by value.
        findings_payload = self._masker.sanitize_layer_b1(findings)
        findings_json_bytes = json.dumps(findings_payload, indent=2, ensure_ascii=False).encode("utf-8")
        payloads.append(("report_json", "report/findings.json", False, findings_json_bytes))

        # 2. REPORT.md (+ offloaded detailed traces if exceeding inline byte cap)
        report_md, offloaded = self._render_main_report_with_offload(
            findings,
            coverage_summary,
            generation_id,
            half_chains=half_chains,
            inline_body_max_bytes=inline_body_max_bytes,
            salvaged=is_salvaged,
            capabilities=capabilities,
        )
        payloads.append(("report_md", "report/REPORT.md", True, mask_secrets(report_md).encode("utf-8")))
        for detail_rel, detail_md in offloaded:
            payloads.append(("report_detail", detail_rel, True, mask_secrets(detail_md).encode("utf-8")))

        # 2b. SECURITY-ISSUES.md (single well-organized executive security issues view: confirmed + needs_validation + unverified)
        sec_issues_md = self._render_security_issues_summary(
            findings,
            generation_id,
            unverified_candidates=unverified_candidates,
        )
        payloads.append(("report_security_issues", "report/SECURITY-ISSUES.md", True, mask_secrets(sec_issues_md).encode("utf-8")))

        # 3. NEEDS-VALIDATION.md
        needs_val_md = self._render_needs_validation(
            findings, generation_id, half_chains=half_chains,
            unverified_candidates=unverified_candidates,
        )
        payloads.append(("report_needs_validation", "report/NEEDS-VALIDATION.md", True, mask_secrets(needs_val_md).encode("utf-8")))

        # 4. COVERAGE.md & coverage.csv
        cov_md = self._render_coverage_md(coverage_summary, generation_id)
        payloads.append(("report_coverage_md", "report/COVERAGE.md", True, mask_secrets(cov_md).encode("utf-8")))

        cov_csv = self._render_coverage_csv(coverage_summary.get("file_breakdown", []), generation_id)
        payloads.append(("report_coverage_csv", "report/coverage.csv", True, mask_csv_text(cov_csv).encode("utf-8")))

        # 5. AUDIT-TRAIL.md
        trail_md = self._render_audit_trail(events, findings, generation_id)
        payloads.append(("report_trail", "report/AUDIT-TRAIL.md", True, mask_secrets(trail_md).encode("utf-8")))

        # 6. COST.md
        cost_md = self._render_cost_report(cost_metrics, generation_id)
        payloads.append(("report_cost", "report/COST.md", True, mask_secrets(cost_md).encode("utf-8")))

        # 7. SKILL-REVIEW.md (Layer B1 local) and canonical Layer B2 skill-review/portable.json
        #    (always persisted with export_locked=True per SYSTEM_DESIGN_V2_1.md §3.1/§3.4)
        if lessons_md is not None:
            lessons_text = f"<!-- generation_id: {generation_id} -->\n" + lessons_md if generation_id not in lessons_md else lessons_md
            payloads.append(("lessons", "report/lessons.md", True, mask_secrets(lessons_text).encode("utf-8")))

        review_md = self._render_skill_review_md(anomalies, generation_id, sk_review_doc=sk_review_doc)
        payloads.append(("skill_review_md", "skill-review/SKILL-REVIEW.md", True, mask_secrets(review_md).encode("utf-8")))

        if portable_b2 is None:
            _, portable_b2 = SelfReview(None).metrics(
                run_id=self.run_id,
                generation_id=generation_id,
                run_state=self.run_state,
                    coverage_summary=coverage_summary,
                cost_metrics=cost_metrics,
                findings=findings,
                events=events,
            )
        review_json = self._build_portable_skill_review(
            anomalies, coverage_summary, cost_metrics, findings,
            portable_b2=portable_b2,
            report_generation_id=report_generation_id,
        )
        payloads.append((
            "skill_review_json",
            "skill-review/portable.json",
            False,
            mask_json_text(json.dumps(review_json, indent=2, sort_keys=True, ensure_ascii=False)).encode("utf-8"),
        ))

        return payloads

    # -------------------------------------------------- staged publication
    @staticmethod
    def _layer_b1_clean(payloads: List[Tuple[str, str, bool, bytes]]) -> bool:
        """True when no staged B1 text deliverable still carries a maskable secret literal."""
        for _, rel_path, _, content in payloads:
            if rel_path.endswith("portable.json"):
                continue
            if not rel_path.startswith(("report/", "skill-review/SKILL-REVIEW")):
                continue
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if mask_secrets(text) != text:
                return False
        return True

    def _stage_and_publish(
        self,
        payloads: List[Tuple[str, str, bool, bytes]],
        generation_id: str,
        report_generation_id: Optional[int] = None,
    ) -> None:
        """Two-phase publication (DSR-036 / SWR21-024): stage + single-transaction commit."""
        rep_gen_num = int(report_generation_id if report_generation_id is not None else self.report_generation_id)
        staged = self._stage_payloads(payloads, generation_id, rep_gen_num)
        self._commit_staged_list(staged, generation_id, rep_gen_num)

    def _stage_payloads(
        self,
        payloads: List[Tuple[str, str, bool, bytes]],
        generation_id: str,
        rep_gen_num: int,
    ) -> List[Tuple[Path, Path, str, str, bool, bytes]]:
        """Phase A + B only: stage temp writes (fsync) and verify markers.

        NO atomic replace happens here -- the caller may evaluate gates on the
        staged bytes (SD §5.3 / SWR21-024 two-phase pipeline) and either commit
        via `_commit_staged_list` or discard via `_cleanup_staged` without ever
        touching the previous完好 generation.
        """
        run_dir = self.artifacts.run_dir
        staged: List[Tuple[Path, Path, str, str, bool, bytes]] = []
        gen_dir = self._generation_dir(generation_id)

        # ---- Phase A: stage all writes before any commit point.
        # Two durable copies per payload:
        #   * the AUTHORITATIVE copy inside the immutable generation directory
        #     (`report/generations/<gen>/<rel>`), invisible to readers until the
        #     ledger transaction below declares this generation published; and
        #   * a temp file beside the legacy path for the post-commit
        #     compatibility mirror (A2: legacy paths are never the commit
        #     point -- readers resolve the committed generation via the DB).
        current_tmp: Optional[Path] = None
        try:
            for kind, rel_path, has_marker, content in payloads:
                final_path = run_dir / rel_path
                final_path.parent.mkdir(parents=True, exist_ok=True)
                gen_path = gen_dir / rel_path
                gen_path.parent.mkdir(parents=True, exist_ok=True)
                with open(gen_path, "wb") as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
                current_tmp = final_path.parent / f".tmp-stage-{generation_id}-{final_path.name}"
                with open(current_tmp, "wb") as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
                staged.append((current_tmp, final_path, kind, rel_path, has_marker, content))
                current_tmp = None
            self._fsync_dir(gen_dir)
        except OSError as e:
            self._cleanup_staged(list(tmp for tmp, _, _, _, _, _ in staged) + ([current_tmp] if current_tmp else []))
            self._remove_generation_dir(generation_id)
            raise StorageError(f"Failed to stage report artifact {rel_path}: {e}")

        # ---- Phase B: verify staged generation markers.
        # Markdown/CSV media carry the literal generation id; the Layer B2
        # portable.json is verified structurally via its `report_generation_id`
        # integer (the V2.1 portable_review whitelist forbids free-form
        # generation strings), preserving the same-generation guarantee.
        try:
            for tmp_path, _, kind, rel_path, has_marker, _ in staged:
                written = tmp_path.read_bytes()
                if has_marker and generation_id.encode("utf-8") not in written:
                    raise StorageError(
                        f"Staged artifact {rel_path} does not carry generation {generation_id}; aborting publish"
                    )
                if kind == "skill_review_json":
                    try:
                        staged_portable = json.loads(written.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError) as exc:
                        raise StorageError(
                            f"Staged artifact {rel_path} is not valid JSON; aborting publish: {exc}"
                        )
                    if int(staged_portable.get("report_generation_id", -1)) != rep_gen_num:
                        raise StorageError(
                            f"Staged artifact {rel_path} carries report_generation_id="
                            f"{staged_portable.get('report_generation_id')!r}, expected {rep_gen_num}; aborting publish"
                        )
        except StorageError:
            self._cleanup_staged(tmp for tmp, _, _, _, _, _ in staged)
            self._remove_generation_dir(generation_id)
            raise

        return staged

    def _generation_dir(self, generation_id: str) -> Path:
        """Immutable per-generation staging/authoritative dir under `report/generations/`."""
        return self.artifacts.run_dir / "report" / "generations" / str(generation_id)

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _remove_generation_dir(self, generation_id: str) -> None:
        """Best-effort removal of an UNPUBLISHED generation directory (A2)."""
        import shutil

        try:
            shutil.rmtree(self._generation_dir(generation_id), ignore_errors=True)
        except OSError:
            pass

    def _commit_staged_list(
        self,
        staged: List[Tuple[Path, Path, str, str, bool, bytes]],
        generation_id: str,
        rep_gen_num: int,
        *,
        advance_runs_generation: bool = True,
        final_state: Optional[str] = None,
        state_reason: Optional[str] = None,
    ) -> None:
        """Phase C: the SINGLE commit point (`A2` atomic generation publish).

        One ledger transaction registers the COMPLETE artifact manifest,
        advances `runs.report_generation_id`, and (when supplied) records the
        terminal state transition. The transaction -- not any file rename --
        is what makes a generation visible: readers resolve published files
        through `report/generations/<gen>/`, which was fully written and
        fsynced during staging. Only AFTER the transaction commits is the
        legacy path mirror replaced best-effort for fixed-path readers; a
        crash mid-mirror leaves the authoritative generation untouched.

        Failure before COMMIT leaves the previous generation intact and only
        an invisible staging directory behind.
        """
        conn = self.artifacts.conn
        gen_dir = self._generation_dir(generation_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            from auditkit.ledger.artifacts import _infer_artifact_layer

            for _, _, kind, rel_path, _, content in staged:
                layer = _infer_artifact_layer(rel_path)
                self._register_artifact(
                    kind, rel_path, content, generation_id,
                    layer=layer, report_generation_id=rep_gen_num,
                )
            if advance_runs_generation:
                conn.execute(
                    "UPDATE runs SET report_generation_id = ? WHERE run_id = ?",
                    (rep_gen_num, self.run_id),
                )
            if final_state is not None:
                from auditkit.ledger.event_store import EventStore

                EventStore(conn).transition_state(
                    self.run_id,
                    final_state,
                    reason=state_reason or f"finalized:{final_state}",
                    in_tx=True,
                )
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            self._cleanup_staged(tmp for tmp, _, _, _, _, _ in staged)
            self._remove_generation_dir(generation_id)
            raise
        self._fsync_dir(gen_dir)
        # Post-commit compatibility mirror onto the fixed legacy paths.
        # Best-effort: the authoritative copies live in the generation dir.
        for tmp_path, final_path, _, _, _, _ in staged:
            try:
                os.replace(tmp_path, final_path)
            except OSError:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
        self._fsync_dir(gen_dir.parent)

    @staticmethod
    def _cleanup_staged(tmp_paths) -> None:
        """Remove staged temp files best-effort (publication stays fail-safe)."""
        for tmp_path in tmp_paths:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _register_artifact(
        self,
        kind: str,
        rel_path: str,
        content: bytes,
        generation_id: str,
        *,
        layer: str = "B1",
        report_generation_id: int = 1,
    ) -> None:
        """Delegate idempotent artifact metadata upsert exclusively to ArtifactManager (no raw DB SQL)."""
        self.artifacts.register_staged_artifact(
            self.run_id,
            kind,
            rel_path,
            content,
            layer=layer,
            generation=generation_id,
            report_generation_id=report_generation_id,
        )

    # ------------------------------------------------------------ renderers
    @staticmethod
    def _collect_unpaired_half_chains(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Reconcile the CURRENT unconnected half-chains from the event ledger.

        ``unpaired_half_chain`` events mark records that were unpaired at the
        time they were recorded; a record that a LATER submission paired
        carries a ``connector_paired`` event and is excluded here, so the
        rendered section always reflects the run's final pairing state.

        Requirements: SWR-005(半链对账) / DSR-058(未配对渲染)
        """
        paired_ids = {
            str(e.get("payload", {}).get("frontier_id") or "")
            for e in events
            if e.get("event_type") in ("chain_connected", "connector_paired")
        } | {
            str(e.get("payload", {}).get("probe_id") or "")
            for e in events
            if e.get("event_type") in ("chain_connected", "connector_paired")
        }
        paired_ids.discard("")
        unpaired: List[Dict[str, Any]] = []
        for e in events:
            et = e.get("event_type")
            payload = e.get("payload", {}) or {}
            is_unpaired = (
                et == "unpaired_half_chain"
                or (et == "analysis_gap_recorded" and payload.get("gap_kind") == "unpaired_half_chain")
            )
            if not is_unpaired:
                continue
            if str(payload.get("record_id") or "") in paired_ids:
                continue
            unpaired.append(payload)
        return unpaired

    def _render_main_report_with_offload(
        self,
        findings: List[Dict[str, Any]],
        coverage_summary: Dict[str, Any],
        generation_id: str,
        *,
        half_chains: Optional[List[Dict[str, Any]]] = None,
        inline_body_max_bytes: int = DEFAULT_INLINE_BODY_MAX_BYTES,
        salvaged: bool = False,
        capabilities: Optional[Dict[str, Any]] = None,
        main_report_max_bytes: int = DEFAULT_MAIN_REPORT_MAX_BYTES,
    ) -> Tuple[str, List[Tuple[str, str]]]:
        """Render REPORT.md (first-screen executive dashboard + fixed finding card layout)
        and offload oversized finding step traces to ``report/details/<fid>.md``.

        ``main_report_max_bytes`` bounds REPORT.md up to the last inline card
        (SDR21-036): once the next card would exceed it, that card and every
        later one move whole to ``report/details/<fid>.md`` and only a one-line
        pointer stays inline. The first screen and the summary table are never
        moved. ``0`` disables the budget.
        """
        t = self._lang.t
        confirmed = [f for f in findings if f.get("verdict") == "confirmed"]
        needs_val = [f for f in findings if f.get("verdict") == "needs_validation"]
        unverified = [f for f in findings if f.get("verdict") == "unverified"]
        offloaded: List[Tuple[str, str]] = []

        # Sort confirmed by urgency P0 -> P1 -> P2 -> P3
        def urgency_label(f: Dict[str, Any]) -> str:
            _rating = f.get("rating")
            return _rating.get("final_urgency", "P3") if isinstance(_rating, dict) else "P3"

        def urgency_key(f: Dict[str, Any]) -> int:
            urg = urgency_label(f)
            return URGENCY_ORDER.index(urg) if urg in URGENCY_ORDER else -1

        sorted_confirmed = sorted(confirmed, key=urgency_key, reverse=True)

        # Urgency counts across confirmed findings
        urg_counts = {u: 0 for u in ("P0", "P1", "P2", "P3")}
        for f in confirmed:
            r = f.get("rating") or {}
            urg = r.get("final_urgency", "P3") if isinstance(r, dict) else "P3"
            if urg in urg_counts:
                urg_counts[urg] += 1

        # Fidelity breakdown across file_breakdown / findings
        fid_counts: Dict[str, int] = {}
        for f in findings:
            fk = str(f.get("parse_fidelity") or "")
            if fk:
                fid_counts[fk] = fid_counts.get(fk, 0) + 1
        fid_str = (
            ", ".join(f"`{k}`: {v}" for k, v in sorted(fid_counts.items()))
            if fid_counts
            else "recorded per unit in run.json / COVERAGE.md"
        )

        # First-screen host-capability warning (SDR21-009 / SD §3.1 二):
        # any capability not `enforced` must be surfaced on page one — silence
        # would overclaim the safety posture of the audit environment.
        cap_warn: List[str] = []

        def _collect_non_enforced(node: Any, prefix: str) -> None:
            if isinstance(node, dict):
                st = node.get("state")
                if st in ("unknown", "mitigated") and prefix:
                    cap_warn.append(f"`{prefix}` = `{st}`")
                for k, v in node.items():
                    if isinstance(v, (dict, list)):
                        _collect_non_enforced(v, f"{prefix}.{k}" if prefix else str(k))
            elif isinstance(node, list):
                for v in node:
                    _collect_non_enforced(v, prefix)

        _collect_non_enforced(capabilities or {}, "")

        # Coverage first-screen line
        dims = coverage_summary.get("dimension_covered_lines") or {}
        dim_unk = coverage_summary.get("dimension_unknown") or {}
        denoms = coverage_summary.get("denominators") or {}
        snap_total = denoms.get("snapshot_total", coverage_summary.get("total_inventoried_lines", 0))
        plan_total = denoms.get("plan_scoped_total", snap_total)
        obs_disp = "unknown" if dim_unk.get("observed_read") else str(dims.get("observed_read", 0))
        ctx_disp = dims.get("context_supplied", 0)
        ver_disp = dims.get("verified_anchor", dims.get("review_claimed", 0))

        lines = [
            t("report_title"),
            "",
        ]
        if salvaged or self.run_state == "salvaged_from_corrupt":
            lines.append(t("salvaged_banner"))
            lines.append("")

        lines.extend([
            t("dashboard_heading"),
            "",
            f"- **{t('run_id')}**: `{self.run_id}` | **{t('snapshot_id')}**: `{self.snapshot_id}`",
            f"- **{t('status')}**: {self._state_label()} | **{t('generation')}**: `{generation_id}`",
            f"- **{t('fidelity_label')}**: {fid_str}",
            f"- **{t('coverage_label')}** (lines): snapshot_total={snap_total}, plan_scoped_total={plan_total}, context_supplied={ctx_disp}, observed_read={obs_disp}, verified_anchor={ver_disp}",
            f"- **{t('urgency_label')}**: P0={urg_counts['P0']}, P1={urg_counts['P1']}, P2={urg_counts['P2']}, P3={urg_counts['P3']} | **{t('confirmed_findings')}**: {len(confirmed)} | **{t('needs_validation')}**: {len(needs_val)} | **{t('unverified_count')}**: {len(unverified)}",
        ])
        # SDR21-036: the first screen presents the REAL terminal gap list
        # (`coverage_holes`), split from the historical accounting trail
        # (`coverage_gaps`), with an explicit empty state — a missing list
        # would read as "checked, nothing missing".
        holes = coverage_summary.get("coverage_holes") or []
        trail_total = coverage_summary.get("coverage_gaps_total")
        gap_line = f"- **{t('terminal_gaps')}**: {len(holes)}"
        if trail_total is not None:
            gap_line += f" | {t('coverage_trail')}: {trail_total}"
        lines.append(gap_line)
        if holes:
            sample = ", ".join(
                f"`{h.get('path') or h.get('task_id') or '?'}`" for h in holes[:5]
            )
            more = f" (+{len(holes) - 5})" if len(holes) > 5 else ""
            lines.append(f"  - {sample}{more} — {t('gaps_full_list')}")
        else:
            lines.append(f"  - {t('no_terminal_gaps')}")
        # RUN-LESSONS D3b: a complete-with-residual run discloses the same
        # structural counts the receipt carried (single source: finalize
        # classification) — the conclusion may not read as a bare
        # "complete" while structural residual exists.
        residual = coverage_summary.get("complete_residual")
        if residual:
            res_parts = [
                f"uncovered_tail_overflow={residual.get('uncovered_tail_overflow', 0)}",
                f"strong_signal_unexamined={residual.get('strong_signal_unexamined', 0)}",
                f"unresolved_skipped_ranges={residual.get('unresolved_skipped_ranges', 0)}",
            ]
            if residual.get("unprocessed_units"):
                res_parts.append(f"unprocessed_units={residual['unprocessed_units']}")
            lines.append(f"- **{t('complete_residual_label')}**: {', '.join(res_parts)}")
        if half_chains:
            # RUN-LESSONS D2-A: the unconnected half-chain count is
            # stratified by record kind — frontier leads (exploratory) vs
            # sink_probe (sink-probe evidence exists; D2-B follow-up
            # candidates). Unknown kinds keep an explicit bucket.
            fk = sum(1 for h in half_chains if h.get("record_kind") == "frontier")
            sk = sum(1 for h in half_chains if h.get("record_kind") == "sink_probe")
            ok = len(half_chains) - fk - sk
            strat = f"{t('half_chain_frontier')}={fk}, {t('half_chain_sink_probe')}={sk}"
            if ok:
                strat += f", other={ok}"
            lines.append(
                f"- **{t('half_chain_section').strip('# ').strip()}**: {len(half_chains)} ({strat})"
            )
        if cap_warn:
            lines.append("")
            lines.append(
                "> **⚠ Host Capability Warning（宿主能力警示）**: 以下能力维度未达 `enforced`，"
                "不构成已实证的安全承诺（SD §3.1 二：unknown 视为未受控）: "
                + ", ".join(cap_warn)
            )
        if self._lang.fallback_applied:
            lines.append(self._lang.fallback_note)
        lines.append(t("findings_summary"))
        lines.append("")
        lines.append(f"| {t('col_id')} | {t('col_urgency')} | {t('col_severity')} | {t('col_issue')} | {t('col_title')} | {t('col_location')} |")
        lines.append("|---|---|---|---|---|---|")

        if not sorted_confirmed:
            lines.append(f"| — | — | — | — | {t('no_confirmed')} | — |")
        else:
            for f in sorted_confirmed:
                fid = f.get("finding_id")
                _rating = f.get("rating")
                urg = _rating.get("final_urgency", "P3") if isinstance(_rating, dict) else "P3"
                sev = _rating.get("final_severity", "Info") if isinstance(_rating, dict) else "Info"
                issue = f.get("issue", "general")
                title = f.get("title", "")
                sink = f.get("sink", {})
                loc = f"`{sink.get('path', '?')}:{sink.get('line', '?')}`"
                def _md_cell(val: Any) -> str:
                    return str(val).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
                lines.append(
                    f"| {_md_cell(fid)} | **{_md_cell(urg)}** | {_md_cell(sev)} | `{_md_cell(issue)}` | {_md_cell(title)} | {_md_cell(loc)} |"
                )

        lines.append(t("detailed_findings"))
        lines.append("")

        def _safe_fid(fid: str) -> str:
            return "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in fid)

        def _card(f: Dict[str, Any], inline_limit: int) -> Tuple[List[str], List[Tuple[str, str]]]:
            """Fixed card layout (SDR21-036): id/urgency -> verdict/level/factors ->
            Source->Sink chain -> guards -> preconditions -> remediation -> provenance."""
            card: List[str] = []
            card_off: List[Tuple[str, str]] = []
            fid = str(f.get("finding_id") or "F-UNKNOWN")
            _rating = f.get("rating")
            urg = _rating.get("final_urgency", "P3") if isinstance(_rating, dict) else "P3"
            sev = _rating.get("final_severity", "Info") if isinstance(_rating, dict) else "Info"
            title = f.get("title", "")
            source = f.get("source", {})
            sink = f.get("sink", {})
            steps = f.get("steps", [])
            remediation = f.get("remediation", {})

            step_lines: List[str] = []
            for idx, s in enumerate(steps, start=1):
                if isinstance(s, dict):
                    step_lines.append(f"  {idx}. `{s.get('path')}:{s.get('line')}` - [{s.get('role')}] {s.get('note')}")
                else:
                    step_lines.append(f"  {idx}. {s}")

            steps_blob = "\n".join(step_lines).encode("utf-8")
            card.append(f"### {fid} [{urg}] {title}")
            card.append("")
            card.append(f"- **{t('verdict')}**: `{f.get('verdict')}` | **{t('evidence_level')}**: `{f.get('evidence_level')}` | **{t('severity')}**: `{sev}`")
            rating = _rating if isinstance(_rating, dict) else {}
            factors = rating.get("factor_reasons", {}) or {}
            card.append(
                f"- **{t('impact')}**: {rating.get('impact', 'N/A')} — "
                f"{factors.get('impact_why', 'N/A')}"
            )
            card.append(
                f"- **{t('exploitability')}**: {rating.get('exploitability', 'N/A')} — "
                f"{factors.get('exploitability_why', 'N/A')}"
            )
            card.append(f"- **Source**: `{source.get('path')}:{source.get('line')}` ({source.get('kind', 'input')})")
            card.append(f"- **Sink**: `{sink.get('path')}:{sink.get('line')}` ({sink.get('kind', 'sensitive_op')})")
            card.append(t("taint_path"))
            if inline_limit > 0 and len(steps_blob) > inline_limit:
                safe_fid = _safe_fid(fid)
                detail_rel = f"report/details/{safe_fid}.md"
                detail_md = "\n".join([
                    f"# Finding Detail: {fid}",
                    f"- **Generation**: `{generation_id}`",
                    f"- **Run ID**: `{self.run_id}`",
                    "",
                    "## Full Taint Path",
                    *step_lines,
                ])
                card_off.append((detail_rel, detail_md))
                card.append(f"  - {t('offloaded_note')} [`details/{safe_fid}.md`](details/{safe_fid}.md) ({len(steps_blob)} bytes)")
                for preview in step_lines[:3]:
                    card.append(preview)
            else:
                card.extend(step_lines)

            guards = f.get("guards", []) or []
            card.append(f"- **{t('guards')}**:")
            if guards:
                for g in guards:
                    if isinstance(g, dict):
                        card.append(
                            f"  - `{g.get('guard_id', '')}` [{g.get('status', 'unknown')}] "
                            f"{g.get('mechanism', '')} "
                            f"(applicability: {g.get('applicability', 'N/A')})"
                        )
                    else:
                        card.append(f"  - {g}")
            else:
                card.append(f"  - {t('guards_none')}")
            card.append(f"- **{t('attacker')}**: `{f.get('attacker', 'unknown')}`")
            preconds = f.get("preconditions", []) or []
            if preconds:
                for p in preconds:
                    card.append(f"- **{t('preconditions')}**: {p}")
            else:
                card.append(f"- **{t('preconditions')}**: {t('preconditions_none')}")

            card.append("")
            rem_text = remediation.get("change") or remediation.get("summary") or "N/A"
            card.append(f"{t('remediation')}: {rem_text}")
            card.append(f"{t('regression_test')}: {remediation.get('regression_test') or 'N/A'}")
            prov = f.get("provenance")
            if isinstance(prov, dict) and prov:
                prov_disp = "; ".join(
                    f"{k}=" + (", ".join(f"`{x}`" for x in v) if isinstance(v, list) else f"`{v}`")
                    for k, v in prov.items()
                    if v not in (None, "", [])
                ) or t("card_provenance_none")
            elif prov:
                prov_disp = f"`{prov}`"
            else:
                prov_disp = t("card_provenance_none")
            card.append(f"- **{t('card_provenance')}**: {prov_disp}")
            card.append("")
            return card, card_off

        used_bytes = len("\n".join(lines).encode("utf-8"))
        # B3 (2026-12-12 review): reserve bytes for what the card-loop
        # accounting previously ignored — the EXACT limitations tail and the
        # offload-pointer note+rows. Without the reservation the "budget"
        # only bounded the prefix; the final hard-cap pass below catches any
        # residual drift by paging summary-table rows.
        tail_lines = [
            t("limitations"),
            "",
            t("limitation_static"),
            t("limitation_env"),
            t("limitation_secrets"),
        ]
        tail_bytes = len("\n".join(["", *tail_lines, ""]).encode("utf-8"))
        pointer_note_bytes = len(
            f"> {t('card_moved_note')} `report/details/` (main report budget {main_report_max_bytes} bytes):".encode("utf-8")
        ) + 192
        tail_allowance = tail_bytes + pointer_note_bytes
        effective_budget = max(0, main_report_max_bytes - tail_allowance) if main_report_max_bytes > 0 else 0
        budget_note_emitted = False
        for f in sorted_confirmed:
          try:
            card, card_off = _card(f, inline_body_max_bytes)
            card_bytes = len("\n".join(card).encode("utf-8")) + 1
            if effective_budget > 0 and (
                budget_note_emitted or used_bytes + card_bytes > effective_budget
            ):
                # Total main-report budget exceeded: the whole card moves to
                # report/details/<fid>.md; the summary table keeps its row.
                fid = str(f.get("finding_id") or "F-UNKNOWN")
                safe_fid = _safe_fid(fid)
                full_card, _ = _card(f, 0)
                offloaded.append((
                    f"report/details/{safe_fid}.md",
                    "\n".join([
                        f"# Finding Detail: {fid}",
                        f"- **Generation**: `{generation_id}`",
                        f"- **Run ID**: `{self.run_id}`",
                        "",
                        *full_card,
                    ]),
                ))
                if not budget_note_emitted:
                    lines.append(f"> {t('card_moved_note')} `report/details/` (main report budget {main_report_max_bytes} bytes):")
                    lines.append("")
                    budget_note_emitted = True
                lines.append(f"- [{fid}](details/{safe_fid}.md) [{urgency_label(f)}] {f.get('title', '')}")
            else:
                lines.extend(card)
                offloaded.extend(card_off)
                used_bytes += card_bytes
          except Exception as render_err:  # noqa: BLE001 -- per-finding isolation
            fid = f.get("finding_id", "?") if isinstance(f, dict) else "?"
            lines.append(f"### {fid}")
            lines.append("")
            lines.append(
                f"> [degraded] this finding could not be fully rendered "
                f"({type(render_err).__name__}); its record remains in "
                f"findings.json for manual review"
            )
            lines.append("")

        if budget_note_emitted:
            lines.append("")
        lines.extend(tail_lines)

        report_text = "\n".join(lines)
        # B3 hard cap: the FINAL UTF-8 byte length is what the budget bounds.
        # If accounting drift (or a huge summary table) still pushes the full
        # document over, the summary table pages to an attachment — first
        # screen stats and priority rows stay inline, a pointer notes the move.
        if main_report_max_bytes > 0:
            report_text, paged = self._page_summary_table_if_over(
                report_text, main_report_max_bytes, generation_id, t,
            )
            offloaded.extend(paged)
        return report_text, offloaded

    def _page_summary_table_if_over(
        self,
        report_text: str,
        budget: int,
        generation_id: str,
        t: Any,
    ) -> Tuple[str, List[Tuple[str, str]]]:
        """Page summary-table rows to `report/details/findings-table.md` until
        the FULL report fits the hard byte budget (SDR21-036, B3). The first
        screen and at least the top row stay inline; if even the minimal
        document exceeds the budget the overshoot is disclosed inline rather
        than silently accepted."""
        if len(report_text.encode("utf-8")) <= budget:
            return report_text, []
        lines = report_text.split("\n")
        heading_idx = next((i for i, ln in enumerate(lines) if ln.strip() == str(t("findings_summary")).strip()), None)
        detail_idx = next((i for i, ln in enumerate(lines) if ln.strip() == str(t("detailed_findings")).strip()), None)
        if heading_idx is None or detail_idx is None or detail_idx <= heading_idx:
            return report_text, []
        block = lines[heading_idx + 1:detail_idx]
        col_header_i = next((i for i, ln in enumerate(block) if ln.startswith("| ")), None)
        if col_header_i is None:
            return report_text, []
        col_header = block[col_header_i]
        col_sep = block[col_header_i + 1] if col_header_i + 1 < len(block) and block[col_header_i + 1].startswith("|") else "|---|---|---|---|---|---|"
        rows = [ln for ln in block[col_header_i + 2:] if ln.startswith("|")]
        if not rows:
            return report_text, []
        # 2026-12-12 review P0: the document regions are frozen ONCE and every
        # rebuild COMPOSES a fresh string from them. The previous loop assigned
        # back into the same ``lines`` list with the original indices, so every
        # round after the first sliced a shifted region and destroyed card
        # bodies (findings vanished from both the inline report and the
        # attachment). head = everything through the summary heading;
        # table_head = the column header + separator; tail = from the detail
        # heading onward. Only ``kept`` (the inline rows) changes per round.
        head = lines[: heading_idx + 1]
        table_head = block[: col_header_i + 2]
        tail = lines[detail_idx:]
        moved: List[str] = []

        def _rebuild(kept: List[str], moved_rows: List[str]) -> str:
            return "\n".join(
                head
                + table_head
                + kept
                + ["", f"> {t('table_paged_note')} `details/findings-table.md` ({len(moved_rows)} rows)"]
                + [""]
                + tail
            )

        paged_text = report_text
        while len(rows) > 1 and len(paged_text.encode("utf-8")) > budget:
            moved.insert(0, rows.pop())
            paged_text = _rebuild(rows, moved)
        if len(paged_text.encode("utf-8")) > budget:
            # Budget unattainable even with a single table row: disclose the
            # overshoot honestly instead of silently violating the cap.
            over = len(paged_text.encode("utf-8")) - budget
            paged_text += (
                f"\n\n> [budget-overshoot] main report exceeds the configured "
                f"byte budget by {over} bytes even with the summary table paged; "
                "raise `main_report_max_bytes` or accept the overshoot explicitly."
            )
        if not moved:
            return paged_text, []
        attachment = "\n".join([
            "# Findings Table (paged from REPORT.md)",
            f"- **Generation**: `{generation_id}`",
            f"- **Run ID**: `{self.run_id}`",
            "",
            col_header,
            col_sep,
            *moved,
        ])
        return paged_text, [("report/details/findings-table.md", attachment)]

    def _state_label(self) -> str:
        """Render the terminal-state label in the resolved report language.

        Requirements: SWR-012(终态呈现) / DSR-068(状态本地化)
        """
        label = self._lang.state(self.run_state)
        return f"{label} (`{self.run_state}`)"

    def _render_needs_validation(
        self,
        findings: List[Dict[str, Any]],
        generation_id: str,
        half_chains: Optional[List[Dict[str, Any]]] = None,
        unverified_candidates: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Render the pending-work report (DSR-066 / SR-005 / SR-007).

        - Pending items: verdicts ``needs_validation`` AND ``unverified``
          (DSR-066: candidates whose verification never completed stay visible).
        - Unconnected half-chains (frontier / dangling sink) that remained
          unpaired after run-level aggregation (DSR-058 / SR-005).
        - Unverified candidates with their reason, at candidate granularity.

        Requirements: SWR-012(未决渲染) / DSR-066(未验证保留), DSR-058(半链呈现)
        """
        t = self._lang.t
        needs_val = [
            f for f in findings if f.get("verdict") in ("needs_validation", "unverified")
        ]
        half_chains = half_chains or []
        unverified_candidates = unverified_candidates or []

        lines = [
            t("needs_val_title"),
            f"{t('run_id')}: `{self.run_id}` | {t('generation')}: `{generation_id}` | {t('total_items')}: {len(needs_val)}",
            "",
        ]

        if not needs_val:
            lines.append(t("no_needs_val"))
        for f in needs_val:
            fid = f.get("finding_id")
            _rating = f.get("rating")
            prio = _rating.get("validation_priority", "V2") if isinstance(_rating, dict) else "V2"
            title = f.get("title", "")
            blockers = f.get("blockers", [])
            plan = f.get("validation_plan", "")

            lines.append(f"### {fid} [{t('priority')}: {prio}] {title}")
            if f.get("verdict") == "unverified":
                lines.append(f"- {t('unverified_reason_label')} {f.get('unverified_reason', '')}")
                if f.get("verify_task_id"):
                    lines.append(
                        f"- {t('verify_task_state')}: `{f.get('verify_task_id')}` "
                        f"({f.get('verify_task_state', 'unknown')})"
                    )
                source = f.get("source", {}) or {}
                sink = f.get("sink", {}) or {}
                if source.get("path") or sink.get("path"):
                    lines.append(
                        f"- Source: `{source.get('path', '?')}:{source.get('line', '?')}` -> "
                        f"Sink: `{sink.get('path', '?')}:{sink.get('line', '?')}`"
                    )
            if blockers:
                lines.append(f"- {t('blockers')}:")
                for b in blockers:
                    lines.append(f"  - {b}")
            if plan:
                lines.append(f"- {t('validation_plan')}: {plan}")
            lines.append("")

        # --- Unconnected half-chains (SR-005 / DSR-058) ---------------------
        lines.append(t("half_chain_section"))
        lines.append("")
        lines.append(t("half_chain_note"))
        lines.append("")
        if not half_chains:
            lines.append(t("half_chain_none"))
        else:
            lines.append(
                f"| {t('col_record_kind')} | {t('col_record_id')} | {t('col_boundary')} "
                f"| {t('col_symbol')} | {t('col_source_task')} |"
            )
            lines.append("|---|---|---|---|---|")
            for hc in half_chains:
                lines.append(
                    f"| `{hc.get('record_kind', '')}` | `{hc.get('record_id', '')}` "
                    f"| {hc.get('boundary', '')} | `{hc.get('symbol', '')}` "
                    f"| `{hc.get('source_task_id', '')}` |"
                )
        lines.append("")

        # --- Unverified candidates (DSR-066) --------------------------------
        lines.append(t("unverified_section"))
        lines.append("")
        if not unverified_candidates:
            lines.append(t("unverified_none"))
        else:
            for cand in unverified_candidates:
                cand_ids = ", ".join(cand.get("candidate_refs", []) or ["—"])
                lines.append(
                    f"### {cand.get('finding_id')} — candidate `{cand_ids}` "
                    f"[{t('verify_task_state')}: {cand.get('verify_task_state', 'unknown')}]"
                )
                lines.append(
                    f"- {t('unverified_reason_label')} {cand.get('unverified_reason', '')}"
                )
                source = cand.get("source", {}) or {}
                sink = cand.get("sink", {}) or {}
                if source.get("path") or sink.get("path"):
                    lines.append(
                        f"- Source: `{source.get('path', '?')}:{source.get('line', '?')}` -> "
                        f"Sink: `{sink.get('path', '?')}:{sink.get('line', '?')}`"
                    )
                lines.append("")
        return "\n".join(lines)

    def _render_security_issues_summary(
        self,
        findings: List[Dict[str, Any]],
        generation_id: str,
        unverified_candidates: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Render a structured single-file executive security issues summary (confirmed + needs_validation + unverified)."""
        from auditkit.reporting.consolidate import (
            partition_and_sort_findings,
            render_security_issues_sections,
        )

        is_zh = getattr(self._lang, "language", "en") == "zh"
        confirmed, needs_val, unverified = partition_and_sort_findings(findings)
        lines: List[str] = [
            f"# {'信息安全问题总览报告 (Security Issues)' if is_zh else 'Security Issues Summary Report'}",
            f"- **Run ID**: `{self.run_id}` | **{'代次' if is_zh else 'Generation'}**: `{generation_id}` | "
            f"**confirmed**: {len(confirmed)} | **needs_validation**: {len(needs_val)} | **unverified**: {len(unverified)}",
            "",
        ]
        lines.extend(
            render_security_issues_sections(
                confirmed,
                needs_val,
                unverified,
                is_zh=is_zh,
                show_partition_col=False,
                unverified_candidates=unverified_candidates,
            )
        )
        # RUN-LESSONS D1 appendix: root-cause cluster view by exact sink
        # identity (pure derived view; members never merged or removed).
        from auditkit.reporting.clusters import build_clusters, render_cluster_section

        lines.append("")
        lines.extend(render_cluster_section(build_clusters(findings), is_zh=is_zh))
        lines.append("")
        return "\n".join(lines)

    def _render_coverage_md(self, coverage_summary: Dict[str, Any], generation_id: str) -> str:
        """Render COVERAGE.md with per-dimension coverage and unknown flags.

        Requirements: SWR-021(覆盖报告) / DSR-034(维度分层)
        """
        t = self._lang.t
        lines = [
            t("coverage_title"),
            "",
            f"- **{t('run_id')}**: `{self.run_id}`",
            f"- **{t('generation')}**: `{generation_id}`",
            f"- **{t('total_files')}**: {coverage_summary.get('total_files', 0)}",
            f"- **{t('inventoried_lines')}**: {coverage_summary.get('total_inventoried_lines', 0)}",
        ]
        if coverage_summary.get("unknown"):
            lines.append(
                f"- **unknown**: true ({coverage_summary.get('unknown_reason', 'coverage data unavailable')})"
            )
        lines.append(t("dim_coverage"))
        lines.append("")
        lines.append(f"| {t('col_dimension')} | {t('col_covered')} | {t('col_pct')} |")
        lines.append("|---|---|---|")
        pcts = coverage_summary.get("dimension_percentages", {})
        totals = coverage_summary.get("dimension_covered_lines", {})
        for dim, pct in pcts.items():
            # Unknown stays unknown (design principle 8): missing observed_read
            # telemetry or an empty plan scope yields pct=None -- rendering
            # "None%" claimed a measurement that was never taken.
            pct_str = f"{pct}%" if isinstance(pct, (int, float)) and not isinstance(pct, bool) else "unknown"
            lines.append(f"| `{dim}` | {totals.get(dim, 0)} | {pct_str} |")
        legend = coverage_summary.get("dimension_legend") or {}
        if legend:
            lines.append("")
            lines.append(f"**{t('dim_legend') if t('dim_legend') != 'dim_legend' else 'Dimension semantics'}** (union of lines, not sums)")
            for dim, desc in legend.items():
                lines.append(f"- `{dim}`: {desc}")
        holes = coverage_summary.get("coverage_holes") or []
        if holes:
            lines.append("")
            lines.append("## Coverage holes")
            lines.append("")
            for h in holes[:50]:
                path = h.get("path") or h.get("task_id") or "?"
                reason = str(h.get("reason") or "")[:200]
                lines.append(f"- `{path}`: {reason}")
            if len(holes) > 50:
                lines.append(f"- ... ({len(holes) - 50} more; see finalize value `coverage_holes`)")

        return "\n".join(lines)

    def _render_coverage_csv(self, file_breakdown: List[Dict[str, Any]], generation_id: str) -> str:
        """Render the per-file coverage CSV carrying the generation marker.

        Requirements: SWR-021(逐文件覆盖) / DSR-034(CSV分层), DSR-036(代次标记)
        """
        output = io.StringIO()
        writer = csv.writer(output)
        # DSR-036: leading meta comment carries the generation id so staged
        # files can be verified before publish. CSV consumers should skip
        # leading lines beginning with '#'.
        writer.writerow([f"# generation_id: {generation_id}"])
        writer.writerow(["path", "language", "total_lines", "inventoried", "signal_scanned", "context_supplied", "observed_read", "review_claimed"])

        for f in file_breakdown:
            cov = f.get("coverage_lines", {})
            # The CSV column keeps its historical "review_claimed" name
            # (DSR-036 consumers), but the pure coverage() DTO emits the same
            # dimension under its v2.1 name "verified_anchor" -- read both.
            writer.writerow([
                f.get("path"),
                f.get("language"),
                f.get("total_lines"),
                cov.get("inventoried", 0),
                cov.get("signal_scanned", 0),
                cov.get("context_supplied", 0),
                cov.get("observed_read", 0),
                cov.get("verified_anchor", cov.get("review_claimed", 0)),
            ])
        return output.getvalue()

    def _render_audit_trail(self, events: List[Dict[str, Any]], findings: List[Dict[str, Any]], generation_id: str) -> str:
        """Render AUDIT-TRAIL.md: event timeline plus finding provenance.

        Requirements: SWR-013(轨迹可追溯) / DSR-035(溯源映射)
        """
        t = self._lang.t
        lines = [
            t("trail_title"),
            f"{t('run_id')}: `{self.run_id}` | {t('generation')}: `{generation_id}` | {t('total_events')}: {len(events)}",
            t("timeline"),
            "",
            f"| {t('col_rev')} | {t('col_time')} | {t('col_actor')} | {t('col_event')} |",
            "|---|---|---|---|",
        ]
        for e in events:
            lines.append(f"| {e.get('revision')} | {e.get('occurred_at')} | {e.get('actor')} | `{e.get('event_type')}` |")

        # DSR-035 / SWR-013: every finding must be traceable to its producing
        # hunt/verify tasks and candidate/attempt anchors. All keys present in
        # the finding's provenance block are rendered verbatim.
        lines.append(t("provenance"))
        lines.append("")
        if not findings:
            lines.append("- —")
        for f in findings:
            prov = f.get("provenance", {}) or {}
            # Real-model shape guard (O-01/DA-14 family): a bare-string
            # provenance renders verbatim; only dict provenance has keys.
            if isinstance(prov, dict):
                prov_parts = " | ".join(f"{k}: `{json.dumps(v, ensure_ascii=False)}`" for k, v in prov.items())
            else:
                prov_parts = f"`{prov}`"
            lines.append(f"- **{f.get('finding_id')}**: {prov_parts}")

        return "\n".join(lines)

    def _render_cost_report(self, cost_metrics: Dict[str, Any], generation_id: str) -> str:
        """Render COST.md with explicit denominators and unavailable metrics.

        Requirements: SWR-020(成本报告) / DSR-067(不可计算标注)
        """
        t = self._lang.t
        non_computable = t("non_computable")
        tasks_per_kloc = cost_metrics.get("tasks_per_kloc")
        if tasks_per_kloc is None:
            tasks_per_kloc = f"{non_computable} ({cost_metrics.get('tasks_per_kloc_reason', 'denominator unavailable')})"
        elif cost_metrics.get("tasks_per_kloc_reason"):
            # O-03: every rate line states its denominator (executed tasks,
            # or the documented legacy enqueued fallback) so the report's
            # numbers stay recomputable by the reader.
            tasks_per_kloc = f"{tasks_per_kloc} ({cost_metrics['tasks_per_kloc_reason']})"

        # O-03: the enqueued plan scope and the work actually processed are
        # two different numbers and are rendered as two separate labelled
        # lines — a run that planned 4464 units but processed 7 must not be
        # able to present the plan as executed work.
        total_enqueued = cost_metrics.get(
            "total_enqueued", cost_metrics.get("total_tasks", 0)
        )
        total_executed = cost_metrics.get("total_executed")
        if total_executed is None:
            executed_line = (
                f"{total_enqueued} ({t('executed_not_recorded')})"
            )
        else:
            executed_line = str(total_executed)

        tasks_per_finding = cost_metrics.get("tasks_per_finding")
        if tasks_per_finding is None:
            tasks_per_finding = (
                f"{non_computable} ({cost_metrics.get('tasks_per_finding_reason', 'denominator unavailable')})"
            )
        elif cost_metrics.get("tasks_per_finding_reason"):
            tasks_per_finding = (
                f"{tasks_per_finding} ({cost_metrics['tasks_per_finding_reason']})"
            )

        lines = [
            t("cost_title"),
            "",
            f"- **{t('run_id')}**: `{self.run_id}`",
            f"- **{t('generation')}**: `{generation_id}`",
            f"- **{t('total_tasks')}**: {total_enqueued}",
            f"- **{t('total_tasks_executed')}**: {executed_line}",
            f"- **{t('retries')}**: {cost_metrics.get('retries', 0)}",
            f"- **{t('tasks_per_kloc')}**: {tasks_per_kloc}",
            f"- **{t('tasks_per_finding')}**: {tasks_per_finding}",
            f"- **{t('token_status')}**: {cost_metrics.get('token_availability')}",
        ]
        # 2026-12-12 review: a partial-coverage "exact" sum is disclosed as a
        # known SUBTOTAL with its basis (which attempts were unmeasured).
        if cost_metrics.get("token_basis_reason"):
            lines.append(f"- **{t('token_status')} (basis)**: {cost_metrics.get('token_basis_reason')}")
        if cost_metrics.get("unavailable_reason"):
            lines.append(f"- **{t('unavailable_reason')}**: {cost_metrics.get('unavailable_reason')}")
        if cost_metrics.get("total_tokens") is not None:
            tok_avail = str(cost_metrics.get("token_availability") or "computed")
            lines.append(f"- **Total Tokens**: {cost_metrics.get('total_tokens')} ({tok_avail})")
        if cost_metrics.get("tokens_per_kloc") is not None:
            kloc_suffix = " (subtotal)" if cost_metrics.get("token_availability") == "subtotal" else ""
            lines.append(f"- **Tokens/kLOC**: {cost_metrics.get('tokens_per_kloc')}{kloc_suffix}")
        loss = cost_metrics.get("retry_quarantine_loss")
        if isinstance(loss, dict) and loss:
            lines.append("")
            lines.append(f"## {t('retry_quarantine_loss')}")
            lines.append("")
            for lk, llbl in (
                ("executed_tasks", "m_loss_executed_tasks"),
                ("retried_tasks", "m_loss_retried_tasks"),
                ("redo_tasks", "m_loss_redo_tasks"),
                ("quarantined_tasks", "m_loss_quarantined_tasks"),
            ):
                if lk in loss:
                    lines.append(f"- **{t(llbl)}**: {loss[lk]}")

        # DSR-067: cache hits and protocol overhead are surfaced explicitly;
        # missing host data is marked unavailable with its reason, never zero.
        lines.append(t("cache_section"))
        cache = cost_metrics.get("cache_hits") or {}
        if isinstance(cache, dict) and cache.get("value") is None:
            lines.append(f"- **{t('cache_hits')}**: {t('unavailable')} ({cache.get('reason', 'host data not supplied')})")
        else:
            lines.append(f"- **{t('cache_hits')}**: {cache.get('value') if isinstance(cache, dict) else cache}")
        overhead = cost_metrics.get("protocol_overhead") or {}
        if isinstance(overhead, dict) and overhead.get("value") is None:
            lines.append(f"- **{t('protocol_overhead')}**: {t('unavailable')} ({overhead.get('reason', 'host data not supplied')})")
        else:
            lines.append(f"- **{t('protocol_overhead')}**: {overhead.get('value') if isinstance(overhead, dict) else overhead}")

        lines.append(t("stage_breakdown"))
        lines.append("")
        lines.append(f"| {t('col_stage')} | {t('col_tasks')} |")
        lines.append("|---|---|")
        for stg, cnt in cost_metrics.get("stage_tasks", {}).items():
            lines.append(f"| `{stg}` | {cnt} |")

        # G-2: SYSTEM_DESIGN §6.10 metric table (M4: auto-produced), honest
        # computed/unknown statuses -- missing data is never rendered as zero.
        m10 = cost_metrics.get("six_ten_metrics") or {}
        if m10:
            lines.append(t("metrics_six_ten"))
            lines.append("")
            lines.append(
                f"| {t('col_metric')} | {t('col_value')} | {t('col_status')} |"
            )
            lines.append("|---|---|---|")
            for key, label in (
                ("redo_rate", "m_redo_rate"),
                ("hunt_share_of_executed", "m_hunt_share"),
                ("verify_tasks_per_candidate", "m_verify_per_candidate"),
                ("invalid_task_ratio", "m_invalid_ratio"),
                ("usage_task_coverage_ratio", "m_usage_coverage"),
                ("protocol_overhead_ratio", "m_protocol_overhead_ratio"),
                ("empty_receipt_max_bytes", "m_empty_receipt_bytes"),
            ):
                m = m10.get(key) or {}
                val = m.get("value")
                status = m.get("status", "unknown")
                shown = val if val is not None else "unknown"
                lines.append(f"| {t(label)} | {shown} | {status} |")

        return "\n".join(lines)

    def _render_skill_review_md(
        self,
        anomalies: List[Dict[str, Any]],
        generation_id: str,
        *,
        sk_review_doc: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Render the local SKILL-REVIEW.md (dossier-aware, always written)."""
        t = self._lang.t
        lines = [
            t("review_title"),
            "",
            f"- **{t('run_id')}**: `{self.run_id}`",
            f"- **{t('generation')}**: `{generation_id}`",
            f"- **{t('total_anomalies')}**: {len(anomalies)}",
            t("anomaly_list"),
        ]
        if not anomalies:
            lines.append(t("no_anomalies"))
        else:
            for a in anomalies:
                lines.append(
                    f"- **[{a.get('category')}]** {a.get('evidence')} "
                    f"({t('impact')}: {a.get('impact')}; {t('recommendation')}: {a.get('recommendation')})"
                )
                if a.get("unknown_note"):
                    lines.append(f"  - {t('unknown_note')}: {a.get('unknown_note')}")
        if isinstance(sk_review_doc, dict) and sk_review_doc.get("slo_metrics"):
            lines.append("")
            lines.append("## SLO Telemetry Summary")
            lines.append("")
            for k, v in sk_review_doc["slo_metrics"].items():
                val = v.get("value")
                shown = "null" if val is None else val
                reason = f" ({v.get('reason')})" if val is None and v.get("reason") else ""
                lines.append(f"- `{k}`: `{shown}`{reason}")
        if isinstance(sk_review_doc, dict):
            # SDR21-038: rejection reason distribution / card coverage / retry loss.
            dist = sk_review_doc.get("rejection_reason_distribution")
            if dist:
                lines.append("")
                lines.append(f"## {t('rejection_distribution')}")
                lines.append("")
                for item in dist:
                    lines.append(f"- {item['count']} × {item['reason']}")
            cov = sk_review_doc.get("card_coverage")
            if isinstance(cov, dict):
                lines.append("")
                lines.append(f"## {t('card_coverage')}")
                lines.append("")
                if cov.get("status") == "unknown":
                    lines.append(f"- {t('unavailable')} ({cov.get('reason')})")
                else:
                    lines.append(f"- {t('cards_catalog_active')}: {cov.get('catalog_active')}")
                    lines.append(f"- {t('cards_cited_distinct')}: {cov.get('cited_distinct')}")
                    lines.append(f"- {t('cards_zero_output')}: {cov.get('zero_output_count')}")
                    if cov.get("zero_output_cards"):
                        lines.append(f"- {t('cards_zero_output_list')}: {', '.join(cov['zero_output_cards'])}")
                    if cov.get("cited_uncataloged"):
                        lines.append(f"- {t('cards_uncataloged')}: {', '.join(cov['cited_uncataloged'])}")
                    other_tag = cov.get("cited_other_tag_count") or 0
                    if other_tag:
                        lines.append(f"- {t('cards_other_tag')}: {other_tag}")
            loss = sk_review_doc.get("retry_quarantine_loss")
            if isinstance(loss, dict):
                lines.append("")
                lines.append(f"## {t('retry_quarantine_loss')}")
                lines.append("")
                if loss.get("status") == "unknown":
                    lines.append(f"- {t('unavailable')} ({loss.get('reason')})")
                else:
                    for k in ("executed_tasks", "retried_tasks", "redo_tasks", "quarantined_tasks"):
                        lines.append(f"- {t(f'm_loss_{k}')} : {loss.get(k, 0)}")
        lines.append("")
        lines.append(t("local_dossier_note"))
        return "\n".join(lines)

    # ------------------------------------------------- portable export (Layer B2)
    def _build_portable_skill_review(
        self,
        anomalies: List[Dict[str, Any]],
        coverage_summary: Dict[str, Any],
        cost_metrics: Dict[str, Any],
        findings: List[Dict[str, Any]],
        *,
        portable_b2: Optional[Dict[str, Any]] = None,
        report_generation_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Build Layer B2 sanitized ``portable.json`` (V2.1 dossier_export schema).

        Produces a ``portable_review`` record conformant with
        ``dossier_export.schema.json #/$defs/portable_review``. Aggregate
        statistics only — no free text, no target identifiers, no findings
        detail. Identity/generation fields are bound from the publishing
        context (``report_generation_id`` of THIS publish when supplied,
        falling back to the generator's bound generation).
        """
        base = portable_b2 if isinstance(portable_b2, dict) else {}
        findings_list = [f for f in (findings or []) if isinstance(f, dict)]

        # --- languages: one entry per programming language in this run ------
        languages = self._derive_portable_language_stats(
            coverage_summary or {}, findings_list
        )

        # --- metrics: nullable_metric objects {value, reason?} --------------
        metrics = self._normalize_portable_metrics(
            base.get("metrics"), cost_metrics or {}
        )

        # --- findings_summary: closed verdict enum counts --------------------
        verdict_counts = {"confirmed": 0, "needs_validation": 0, "rejected": 0, "unverified": 0}
        for f in findings_list:
            verdict = str(f.get("verdict", ""))
            if verdict in verdict_counts:
                verdict_counts[verdict] += 1
        base_summary = base.get("findings_summary")
        findings_summary = base_summary if isinstance(base_summary, dict) and base_summary else verdict_counts

        # --- injection_alerts: fixed rule ids + counts only ------------------
        # Never backfill ordinary anomaly categories into injection_alerts when
        # zero injection alerts were detected (SD §1.4 / SWD §4.9 honesty).
        base_alerts = base.get("injection_alerts")
        if isinstance(base_alerts, list) and base_alerts:
            injection_alerts = [
                {"rule_id": str(a.get("rule_id") or "unknown")[:64], "count": max(int(a.get("count") or 0), 0)}
                for a in base_alerts
                if isinstance(a, dict)
            ]
        else:
            injection_alerts = []

        # --- generation metadata (bound from publishing context, not parsing) -
        base_generation = base.get("report_generation_id")
        if isinstance(report_generation_id, int) and report_generation_id >= 0:
            effective_generation = report_generation_id
        elif isinstance(base_generation, int) and base_generation >= 0:
            effective_generation = base_generation
        else:
            effective_generation = int(self.report_generation_id)
        portable_export: Dict[str, Any] = {
            "schema_version": "2.1",
            "export_kind": "portable_review",
            "run_id_digest": hashlib.sha256(self.run_id.encode()).hexdigest(),
            "skill_version": str(base.get("skill_version") or SKILL_VERSION),
            "knowledge_version": str(base.get("knowledge_version") or self.knowledge_version),
            "report_generation_id": effective_generation,
            "revision": int(base["revision"]) if base.get("revision") is not None else self.revision,
            "salvaged_from_corrupt": bool(base.get("salvaged_from_corrupt", self.salvaged_from_corrupt)),
            "export_locked": True,
            "languages": languages,
            "metrics": metrics,
            "findings_summary": findings_summary,
            "coverage": self._derive_portable_coverage(coverage_summary or {}, base),
            "injection_alerts": injection_alerts,
        }
        portable_export = self._masker.sanitize_layer_b2(portable_export, lock_export=True)
        self._enforce_export_whitelist(portable_export)
        return portable_export

    @staticmethod
    def _derive_portable_coverage(
        coverage_summary: Dict[str, Any],
        base: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Two B2-safe aggregate coverage statistics for cross-partition merge.

        - ``context_coverage_ratio``: context_supplied / inventoried lines
          (same semantics as SelfReview SLO ``context_coverage_ratio``),
          recomputed from the live coverage summary; a previously exported
          base value wins when the summary lacks the inputs.
        - ``cards_cited_distinct``: passed through from the finalize-produced
          base document (only the SelfReview stage can count cited cards).

        Missing inputs stay ``None`` -- never fabricated 0 (design principle 8).
        """
        base_cov = base.get("coverage") if isinstance(base.get("coverage"), dict) else {}
        totals = coverage_summary.get("dimension_covered_lines") or {}
        dim_unknown = coverage_summary.get("dimension_unknown") or {}
        inv_lines = totals.get("inventoried")
        ctx_lines = totals.get("context_supplied")
        ratio: Any = None
        if (
            not dim_unknown.get("context_supplied")
            and not dim_unknown.get("inventoried")
            and isinstance(inv_lines, (int, float))
            and not isinstance(inv_lines, bool)
            and isinstance(ctx_lines, (int, float))
            and not isinstance(ctx_lines, bool)
            and inv_lines > 0
        ):
            ratio = round(float(ctx_lines) / float(inv_lines), 4)
        base_ratio = base_cov.get("context_coverage_ratio")
        cards = base_cov.get("cards_cited_distinct")
        # Preserve an explicit null from base (upstream honesty: missing != 0.0).
        if "context_coverage_ratio" in base_cov:
            effective_ratio = base_ratio
        else:
            effective_ratio = ratio
        return {
            "context_coverage_ratio": effective_ratio,
            "cards_cited_distinct": cards if isinstance(cards, int) and not isinstance(cards, bool) else None,
        }

    @staticmethod
    def _derive_portable_language_stats(
        coverage_summary: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Per-programming-language aggregate stats for Layer B2 (no free text).

        - ``unit_count``: audited file units of the language from the coverage
          ``file_breakdown`` (the per-file unit aggregate available at this
          layer — honestly labeled, not a claim of slicer unit counts).
        - ``candidate_count`` / ``confirmed_count``: findings attributed via
          each finding's ``languages`` array.
        - ``fidelity``: majority ``parse_fidelity`` vote among that language's
          findings; conservative ``heuristic_regex`` when unknown.
        """
        fid_rank = {"heuristic_regex": 0, "tool_assisted": 1, "ast_exact": 2}
        stats: Dict[str, Dict[str, int]] = {}
        for entry in coverage_summary.get("file_breakdown") or []:
            if not isinstance(entry, dict):
                continue
            lang = str(entry.get("language") or "unknown")[:64]
            st = stats.setdefault(lang, {"unit_count": 0, "candidate_count": 0, "confirmed_count": 0})
            st["unit_count"] += 1
        fid_votes: Dict[str, Dict[str, int]] = {}
        for f in findings:
            fidelity = f.get("parse_fidelity")
            if fidelity not in SKILL_REVIEW_EXPORT_LANGUAGE_STAT_FIDELITIES:
                fidelity = "heuristic_regex"
            langs = f.get("languages") if isinstance(f.get("languages"), list) else []
            for lang in langs or ["unknown"]:
                lang_key = str(lang)[:64]
                if lang_key not in stats:
                    stats[lang_key] = {"unit_count": 0, "candidate_count": 0, "confirmed_count": 0}
                stats[lang_key]["candidate_count"] += 1
                if f.get("verdict") == "confirmed":
                    stats[lang_key]["confirmed_count"] += 1
                votes = fid_votes.setdefault(lang_key, {})
                votes[fidelity] = votes.get(fidelity, 0) + 1
        out: List[Dict[str, Any]] = []
        for lang in sorted(stats):
            votes = fid_votes.get(lang) or {}
            fidelity = "heuristic_regex"
            if votes:
                best = max(votes.items(), key=lambda kv: (kv[1], fid_rank.get(kv[0], 0)))[0]
                fidelity = best
            st = stats[lang]
            out.append({
                "language": lang,
                "fidelity": fidelity,
                "unit_count": int(st["unit_count"]),
                "candidate_count": int(st["candidate_count"]),
                "confirmed_count": int(st["confirmed_count"]),
            })
        return out

    @staticmethod
    def _normalize_portable_metrics(
        base_metrics: Optional[Any],
        cost_metrics: Dict[str, Any],
    ) -> Dict[str, Dict[str, Any]]:
        """Coerce metric maps into ``nullable_metric`` ({value, reason?}) shape.

        Values that are not numbers become ``null`` (missing observation is
        never fabricated as a number, SWR21-024); reason strings are program
        diagnostics capped at 64 chars. The legacy ``slo_values`` fallback
        (removed 2026-12-11) read a key no producer ever wrote.
        """

        def _num(v: Any) -> Optional[float]:
            return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None

        metrics: Dict[str, Dict[str, Any]] = {}
        if isinstance(base_metrics, dict):
            for k, v in base_metrics.items():
                if not isinstance(v, dict) or "value" not in v:
                    continue
                entry: Dict[str, Any] = {"value": _num(v.get("value"))}
                # B4: reason is ALWAYS carried (null when computed) — the
                # nullable_metric contract requires it so a known-zero is
                # never indistinguishable from an unmeasured observation.
                reason = v.get("reason")
                entry["reason"] = reason.strip()[:64] if isinstance(reason, str) and reason.strip() else None
                # 2026-12-12 review: value+reason BOTH null is now schema-
                # rejected (unfalsifiable metric). A producer that recorded
                # neither still exports with an explicit program-side reason
                # instead of failing the whole dossier at G4.
                if entry["value"] is None and entry["reason"] is None:
                    entry["reason"] = "unmeasured: producer recorded no value and no reason"
                metrics[str(k)[:64]] = entry
        if not metrics:
            total_exec = cost_metrics.get("total_executed", cost_metrics.get("total_tasks"))
            exec_value = _num(total_exec)
            # 2026-12-12 review: value+reason both null is schema-rejected;
            # a portable export with no recorded executed count carries the
            # program-side reason instead of an unfalsifiable metric.
            metrics["total_tasks_executed"] = {
                "value": exec_value,
                "reason": None if exec_value is not None else "unmeasured: no executed-task count recorded",
            }
        return metrics

    @staticmethod
    def _enforce_export_whitelist(export: Dict[str, Any]) -> None:
        """Reject any non-whitelisted key before Layer B2 export (V2.1 portable_review)."""
        for key, value in export.items():
            if key not in SKILL_REVIEW_EXPORT_ALLOWED_ROOT_KEYS:
                raise InvalidInputError(
                    f"skill-review export rejected: non-whitelisted root key '{key}'",
                    details={"key": key},
                )
            if key == "export_kind":
                if value != "portable_review":
                    raise InvalidInputError("skill-review export rejected: export_kind must be 'portable_review'")
            elif key == "export_locked":
                if value is not True:
                    raise InvalidInputError("skill-review export rejected: export_locked must be true")
            elif key == "run_id_digest":
                import re
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                    raise InvalidInputError("skill-review export rejected: run_id_digest must be 64 hex chars")
            elif key in ("skill_version", "knowledge_version"):
                if not isinstance(value, str) or not value:
                    raise InvalidInputError(f"skill-review export rejected: {key} must be non-empty string")
            elif key in ("report_generation_id", "revision"):
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise InvalidInputError(f"skill-review export rejected: {key} must be integer >= 0")
            elif key == "salvaged_from_corrupt":
                if not isinstance(value, bool):
                    raise InvalidInputError("skill-review export rejected: salvaged_from_corrupt must be boolean")
            elif key == "languages":
                if not isinstance(value, list):
                    raise InvalidInputError("skill-review export rejected: languages must be array")
                for item in value:
                    if not isinstance(item, dict):
                        raise InvalidInputError("skill-review export rejected: languages items must be objects")
                    for sub_key in item:
                        if sub_key not in SKILL_REVIEW_EXPORT_LANGUAGE_STAT_KEYS:
                            raise InvalidInputError(
                                f"skill-review export rejected: non-whitelisted language_stat key '{sub_key}'",
                                details={"key": sub_key},
                            )
            elif key == "metrics":
                if not isinstance(value, dict):
                    raise InvalidInputError("skill-review export rejected: metrics must be object")
                for mk, mv in value.items():
                    if not isinstance(mv, dict) or "value" not in mv:
                        raise InvalidInputError(
                            f"skill-review export rejected: metrics['{mk}'] must be {{value: number|null}}"
                        )
            elif key == "findings_summary":
                if not isinstance(value, dict):
                    raise InvalidInputError("skill-review export rejected: findings_summary must be object")
                for fk, fv in value.items():
                    if not isinstance(fv, int) or isinstance(fv, bool) or fv < 0:
                        raise InvalidInputError(
                            f"skill-review export rejected: findings_summary['{fk}'] must be integer >= 0"
                        )
            elif key == "coverage":
                if not isinstance(value, dict):
                    raise InvalidInputError("skill-review export rejected: coverage must be object")
                allowed_cov = {"context_coverage_ratio", "cards_cited_distinct"}
                for ck, cv in value.items():
                    if ck not in allowed_cov:
                        raise InvalidInputError(
                            f"skill-review export rejected: non-whitelisted coverage key '{ck}'",
                            details={"key": ck},
                        )
                    if cv is not None and (not isinstance(cv, (int, float)) or isinstance(cv, bool)):
                        raise InvalidInputError(
                            f"skill-review export rejected: coverage['{ck}'] must be number|null"
                        )
            elif key == "injection_alerts":
                if not isinstance(value, list):
                    raise InvalidInputError("skill-review export rejected: injection_alerts must be array")
                for item in value:
                    if not isinstance(item, dict):
                        raise InvalidInputError("skill-review export rejected: injection_alerts items must be objects")
                    for sub_key in item:
                        if sub_key not in SKILL_REVIEW_EXPORT_INJECTION_ALERT_KEYS:
                            raise InvalidInputError(
                                f"skill-review export rejected: non-whitelisted injection_alert key '{sub_key}'",
                                details={"key": sub_key},
                            )


def build_chain_export_doc(
    run_id: str,
    snapshot_id: str,
    records: List[Dict[str, Any]],
    *,
    masker: Optional[SecretMasker] = None,
    exported_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a schema-compliant `chain_export` payload (`dossier_export.schema.json`)."""
    eff_masker = masker or SecretMasker()
    valid_verdicts = ("confirmed", "needs_validation", "rejected", "unverified")
    valid_levels = ("E1", "E2", "E3")
    chains: List[Dict[str, Any]] = []
    for idx, rec in enumerate(records or []):
        if not isinstance(rec, dict):
            continue
        verdict = str(rec.get("verdict") or "unverified")
        if verdict not in valid_verdicts:
            verdict = "unverified"
        ev_level = str(rec.get("evidence_level") or "E1")
        if ev_level not in valid_levels:
            ev_level = "E1"
        raw_id = rec.get("chain_id") or rec.get("finding_id") or rec.get("candidate_id") or f"chain-{idx + 1}"
        item: Dict[str, Any] = {
            "chain_id": str(raw_id),
            "verdict": verdict,
            "evidence_level": ev_level,
            "source": dict(rec.get("source") or {}),
            "sink": dict(rec.get("sink") or {}),
            "steps": list(rec.get("steps") or []),
            "provenance": dict(rec.get("provenance") or {}),
        }
        if rec.get("finding_id"):
            item["finding_id"] = str(rec["finding_id"])
        cand_refs = rec.get("candidate_refs")
        cand_id = rec.get("candidate_id") or (cand_refs[0] if isinstance(cand_refs, list) and cand_refs else None)
        if cand_id:
            item["candidate_id"] = str(cand_id)
        if rec.get("issue"):
            item["issue"] = str(rec["issue"])
        if isinstance(rec.get("fingerprint"), dict):
            item["fingerprint"] = dict(rec["fingerprint"])
        chains.append(eff_masker.sanitize_layer_b1(item))
    return {
        "schema_version": "2.1",
        "export_kind": "chain_export",
        "run_id": str(run_id or "run"),
        "snapshot_id": str(snapshot_id or "unknown"),
        "exported_at": str(exported_at or datetime.datetime.now(datetime.timezone.utc).isoformat()),
        "chains": chains,
    }


Generator = ReportGenerator
