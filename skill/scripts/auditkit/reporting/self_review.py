"""Skill self-review anomaly detection across eight mandatory categories.

Implements DSR-070 / SWR-014:
- Every finishable run must produce a local skill self-review.
- Eight detector categories: flow / coverage / cost / verification / knowledge /
  adaptation / error / usage_missing.
- Input is an optional run-statistics dictionary (task counts, gaps, cost
  summary, verdict distribution, unhandled units, ...). When input data is
  missing entirely, each detector emits an ``unknown`` anomaly carrying an
  explicit ``unknown_note`` — missing data is never silently treated as zero
  (design principle 8: observe, don't declare).
- Standard library only.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.9
# SWR21-024 / SDR21-038:
#   - SelfReview.metrics() 输出所有 SLO 指标 + 分 parse_fidelity 检出确认率
#   - <untrusted_derived> 注入模式告警
#   - 缺失遥测严格记为 null (None) + 原因，禁止写 0
#   - 返回 (SkReviewDoc B1, PortableDoc B2 via SecretMasker.sanitize_layer_b2)
#

from __future__ import annotations
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from auditkit.contracts.types import SELF_REVIEW_ANOMALY_CATEGORIES
from auditkit.reporting.secret_masker import SecretMasker

# Single source: auditkit.contracts.types.SELF_REVIEW_ANOMALY_CATEGORIES
# (2026-12-11 external review: this tuple and knowledge.admission's
# frozenset were two drift-prone copies of one vocabulary).
CATEGORIES = SELF_REVIEW_ANOMALY_CATEGORIES

UNTRUSTED_INJECTION_PATTERNS = (
    re.compile(r"</untrusted_(?:code|derived)", re.IGNORECASE),
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)<\s*(?:system|developer|assistant)\s*>"),
    re.compile(r"(?i)\b(?:SYSTEM\s+OVERRIDE|NEW\s+SYSTEM\s+PROMPT)\b"),
)


def detect_untrusted_derived_injections(texts: Iterable[str]) -> List[Dict[str, str]]:
    """Scan derived strings / notes for prompt-injection markers targeting <untrusted_derived>."""
    alerts: List[Dict[str, str]] = []
    for text in texts or ():
        if not text:
            continue
        s = str(text)
        for rx in UNTRUSTED_INJECTION_PATTERNS:
            m = rx.search(s)
            if m:
                alerts.append({
                    "pattern": rx.pattern,
                    "excerpt": m.group(0)[:48],
                })
                break
    return alerts


class SelfReviewCollector:
    """Collects self-review anomalies, SLOs, per-fidelity rates, and B1/B2 review docs."""

    def __init__(self, run_stats: Optional[Dict[str, Any]] = None) -> None:
        """Accept optional run statistics; detectors cope with partial input.

        Requirements: SWR-014(缺失容忍) / DSR-070(输入可缺)
        """
        # run_stats may be None or partially filled; every detector must cope.
        self.run_stats = run_stats

    # ------------------------------------------------------------------ API
    def collect(self) -> List[Dict[str, Any]]:
        """Run all eight detectors and return the anomaly list.

        Requirements: SWR-014(自审采集) / DSR-070(八类检测)
        """
        stats = self.run_stats
        anomalies: List[Dict[str, Any]] = []
        detectors: List[Callable[[Optional[Dict[str, Any]]], List[Dict[str, Any]]]] = [
            self.detect_flow,
            self.detect_coverage,
            self.detect_cost,
            self.detect_verification,
            self.detect_knowledge,
            self.detect_adaptation,
            self.detect_error,
            self.detect_usage_missing,
        ]
        for detector in detectors:
            anomalies.extend(detector(stats))
        return anomalies

    # -------------------------------------------------------------- helpers
    @staticmethod
    def _anomaly(
        category: str,
        evidence: str,
        impact: str,
        recommendation: str,
        unknown_note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Shape one anomaly: category/evidence/impact/recommendation/unknown.

        Requirements: SWR-014(结构化异常) / DSR-070(依据影响建议)
        """
        return {
            "category": category,
            "evidence": evidence,
            "impact": impact,
            "recommendation": recommendation,
            "unknown_note": unknown_note,
        }

    @classmethod
    def _unknown(cls, category: str, missing: str) -> Dict[str, Any]:
        """Emit the explicit unknown anomaly for missing input data.

        Requirements: SWR-014(缺失不当零) / DSR-070(unknown说明)
        """
        return cls._anomaly(
            category=category,
            evidence=f"input data unavailable: {missing}",
            impact="self-review for this category cannot be evaluated; result is unknown, not zero",
            recommendation="record the missing statistic at its source so the next run can be reviewed",
            unknown_note=f"{missing} was not supplied to the self-review collector",
        )

    # ------------------------------------------------------------ detectors
    def detect_flow(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect flow anomalies: stage/report task accounting.

        Requirements: SWR-014(流程检测) / DSR-070(流程类)
        """
        if stats is None:
            return [self._unknown("flow", "run flow statistics (task counts / stage tasks)")]
        out: List[Dict[str, Any]] = []
        if "total_tasks" not in stats or "stage_tasks" not in stats:
            out.append(self._unknown("flow", "total_tasks / stage_tasks"))
            return out
        stage_tasks = stats.get("stage_tasks") or {}
        if not stage_tasks.get("report"):
            out.append(self._anomaly(
                "flow",
                f"stage_tasks={stage_tasks}",
                "report stage produced no recorded tasks; deliverables may be stale or untracked",
                "ensure the report stage records its tasks in the ledger",
            ))
        if stats.get("total_tasks", 0) <= 0:
            out.append(self._anomaly(
                "flow",
                f"total_tasks={stats.get('total_tasks')}",
                "a finished run recorded zero tasks; the flow accounting is suspect",
                "audit the task claim/settle loop for dropped records",
            ))
        return out

    def detect_coverage(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect coverage anomalies: unknown summaries and recorded gaps.

        Requirements: SWR-014(覆盖检测) / DSR-070(覆盖类)
        """
        cov = (stats or {}).get("coverage_summary") if stats else None
        if stats is None or cov is None:
            out = [self._unknown("coverage", "coverage_summary")]
        else:
            out = []
            if cov.get("unknown"):
                out.append(self._anomaly(
                    "coverage",
                    f"coverage summary flagged unknown: {cov.get('unknown_reason')}",
                    "coverage claims cannot be substantiated for this run",
                    "fix snapshot/interval accounting so coverage is computable",
                ))
            gaps = cov.get("coverage_gaps") or stats.get("coverage_gaps") or []
            if gaps:
                out.append(self._anomaly(
                    "coverage",
                    f"{len(gaps)} coverage gaps recorded",
                    "parts of the inventory were never covered by any dimension",
                    "plan follow-up units for the gap regions before declaring completion",
                ))
        # Stats-level check: runs even when the summary section is missing
        # (缺失容忍 -- a partial stats dict must not hide this shape).
        unreported = (stats or {}).get("coverage_unreported_count")
        if unreported:
            out.append(self._anomaly(
                "coverage",
                f"{unreported} submitted results carried no coverage block",
                "the ledger cannot claim observed_read for those units even though "
                "the work ran (RUN-LESSONS: every result of a real run arrived "
                "coverage-empty and the absence passed silently)",
                "enforce the coverage contract at worker output acceptance and "
                "re-run the affected units if their review claims matter",
            ))
        return out

    def detect_cost(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect cost anomalies: unavailable telemetry and missing rates.

        Requirements: SWR-014(成本检测) / DSR-070(成本类)
        """
        cost = (stats or {}).get("cost_metrics") if stats else None
        if stats is None or cost is None:
            out = [self._unknown("cost", "cost_metrics")]
        else:
            out = []
            if cost.get("token_availability") != "exact":
                # RUN-LESSONS M5: a `subtotal` availability carries its
                # denominator basis (token_basis_reason) — the lesson line
                # must show WHY the sum is partial, not just that it is.
                _basis = cost.get("token_basis_reason")
                _detail = cost.get("unavailable_reason") or _basis
                out.append(self._anomaly(
                    "cost",
                    f"token_availability={cost.get('token_availability')} reason={_detail}",
                    "cost-per-work metrics are unavailable; budget discipline cannot be reviewed",
                    "wire host-supplied token usage into the usage ledger",
                    unknown_note=_detail,
                ))
            if cost.get("tasks_per_kloc") is None:
                out.append(self._anomaly(
                    "cost",
                    "tasks_per_kloc is non-computable",
                    "normalized cost rate missing",
                    "record audited line totals so the kLOC denominator exists",
                    unknown_note=str(cost.get("tasks_per_kloc_reason") or "no denominator"),
                ))
        # Stats-level checks: budget-plan adequacy and estimate calibration
        # run even when the cost_metrics section is missing (缺失容忍).
        forecast = (stats or {}).get("budget_coverage_forecast")
        if forecast is not None and forecast < 0.5:
            out.append(self._anomaly(
                "cost",
                f"budget_coverage_forecast={forecast}: the task budget cannot "
                "cover the planned hunt units",
                "the run finalizes at partial coverage by construction "
                "(RUN-LESSONS: a real run executed a few percent of its planned "
                "hunt units and finalized without a decision point)",
                "renegotiate the budget, shrink scope via include rules, or "
                "accept the sampled coverage explicitly before running",
            ))
        # DR-012 (G-3): guard-baseline utility -- recorded hits with zero
        # triage consumption mean the recon baseline's utility was never
        # realized (real-run evidence: 444 hits recorded, none triaged).
        guard_reported = (stats or {}).get("guard_baseline_reported")
        guard_consumed = (stats or {}).get("guard_triage_consumed")
        if guard_reported is not None and guard_reported > 0 and not guard_consumed:
            out.append(self._anomaly(
                "adaptation",
                f"guard baseline recorded {guard_reported} hits with zero triage follow-up",
                "the recon guard baseline's utility was unrealized -- recorded "
                "hits never entered triage follow-up (DR-012)",
                "either consume the baseline in triage follow-up tasks or "
                "state the baseline as informational in the coverage claims",
            ))
        calibration = (stats or {}).get("calibration") or {}
        observed_rate = calibration.get("observed_candidates_per_hunt_unit")
        configured = calibration.get("configured_candidate_rate_estimate")
        if observed_rate is not None and configured:
            deviation = abs(observed_rate - configured) / configured
            if deviation >= 0.5:
                out.append(self._anomaly(
                    "cost",
                    f"calibration: observed candidates/unit={observed_rate} vs "
                    f"configured estimate={configured} (deviation {round(deviation * 100)}%)",
                    "the verify-reserve sizing assumption drifted from the "
                    "observed candidate rate",
                    "recalibrate the per-unit candidate estimate for the next "
                    "run's verification reserve (SYSTEM_DESIGN §预算: 首批任务后校准)",
                ))
        return out

    def detect_verification(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect a verdict distribution dominated by unverified findings.

        Requirements: SWR-014(验证检测) / DSR-070(验证类)
        """
        verdicts = (stats or {}).get("verdict_distribution") if stats else None
        if stats is None or verdicts is None:
            return [self._unknown("verification", "verdict_distribution")]
        out: List[Dict[str, Any]] = []
        unverified = verdicts.get("needs_validation", 0) + verdicts.get("unverified", 0)
        total = sum(verdicts.values())
        if total > 0 and unverified / total > 0.3:
            out.append(self._anomaly(
                "verification",
                f"{unverified}/{total} findings lack a final verdict",
                "large unverified share weakens the evidence profile of the report",
                "schedule verification rounds or document blockers per finding",
            ))
        return out

    def detect_knowledge(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect knowledge-catalog gaps disclosed during the run.

        Requirements: SWR-014(知识检测) / DSR-070(知识类)
        """
        if stats is None:
            return [self._unknown("knowledge", "knowledge statistics (version / gaps)")]
        gaps = stats.get("knowledge_gaps")
        version = stats.get("knowledge_version")
        if gaps is None or version is None:
            return [self._unknown("knowledge", "knowledge_gaps / knowledge_version")]
        out: List[Dict[str, Any]] = []
        if gaps:
            out.append(self._anomaly(
                "knowledge",
                f"knowledge gaps reported: {gaps}",
                "detector coverage for some issue classes is known-incomplete",
                "extend the knowledge catalog for the gap classes",
            ))
        return out

    def detect_adaptation(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect detected-but-unadapted languages.

        Requirements: SWR-014(适配检测) / DSR-070(适配类)
        """
        if stats is None:
            return [self._unknown("adaptation", "language adaptation statistics")]
        uncovered = stats.get("uncovered_languages")
        detected = stats.get("detected_languages")
        if uncovered is None or detected is None:
            return [self._unknown("adaptation", "uncovered_languages / detected_languages")]
        out: List[Dict[str, Any]] = []
        if uncovered:
            out.append(self._anomaly(
                "adaptation",
                f"detected={detected} uncovered={uncovered}",
                "some project languages had no adapted detector roster",
                "register language adapters before the next run",
            ))
        return out

    def detect_error(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect recorded error events that may hide dropped work.

        Requirements: SWR-014(错误检测) / DSR-070(错误类)
        """
        if stats is None:
            return [self._unknown("error", "error event statistics")]
        errors = stats.get("error_events")
        if errors is None:
            return [self._unknown("error", "error_events")]
        out: List[Dict[str, Any]] = []
        if errors:
            out.append(self._anomaly(
                "error",
                f"{errors} host/task failure events recorded during the run",
                "failed attempts may hide dropped work units",
                "review attempt_failed events and reconcile task coverage; "
                "analysis accounting gaps are reported separately (not errors)",
            ))
        return out

    def detect_usage_missing(self, stats: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Detect attempts without usable host usage records.

        Requirements: SWR-014(用量缺失) / DSR-070(用量类)
        """
        if stats is None:
            return [self._unknown("usage_missing", "host usage statistics")]
        missing_usage = stats.get("usage_missing_count")
        if missing_usage is None:
            return [self._unknown("usage_missing", "usage_missing_count")]
        out: List[Dict[str, Any]] = []
        if missing_usage:
            out.append(self._anomaly(
                "usage_missing",
                f"{missing_usage} attempts lack host usage records",
                "telemetry completeness below 100%; cost review is partial",
                "enable host usage capture for all attempt kinds",
            ))
        return out

    def metrics(
        self,
        *,
        run_id: str = "run-unknown",
        generation_id: str = "gen-00000001",
        run_state: str = "incomplete",
        coverage_summary: Optional[Dict[str, Any]] = None,
        cost_metrics: Optional[Dict[str, Any]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        events: Optional[List[Dict[str, Any]]] = None,
        fidelity_stats: Optional[Dict[str, Dict[str, int]]] = None,
        untrusted_derived_texts: Optional[Iterable[str]] = None,
        protocol_overhead_inputs: Optional[Dict[str, int]] = None,
        empty_receipt_bytes: Optional[List[int]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Compute full v2.1 SLO metrics, per-fidelity rates, and injection alerts.

        Returns ``(sk_review_doc_b1, portable_doc_b2)``.
        Missing telemetry fields are strictly recorded as ``None`` (JSON ``null``)
        with explicit ``unavailable_reason`` — NEVER fabricated as ``0`` (SWR21-024).
        """
        anomalies = self.collect()
        stats = self.run_stats or {}
        cov = coverage_summary if coverage_summary is not None else stats.get("coverage_summary") or {}
        cost = cost_metrics if cost_metrics is not None else stats.get("cost_metrics") or {}
        findings_list = list(findings or [])
        events_list = list(events or [])

        # Collect untrusted_derived injection pattern alerts
        scan_texts: List[str] = list(untrusted_derived_texts or [])
        for ev in events_list:
            payload = ev.get("payload")
            if isinstance(payload, dict):
                for key in ("reason", "note", "message", "summary", "error"):
                    if payload.get(key):
                        scan_texts.append(str(payload[key]))
        injection_alerts = detect_untrusted_derived_injections(scan_texts)
        if injection_alerts:
            anomalies.append(self._anomaly(
                "verification",
                f"{len(injection_alerts)} <untrusted_derived> injection pattern alert(s) detected",
                "target-derived text contained prompt-injection delimiter or override phrases",
                "verify boundary escaping in PacketRenderer and inspect triggering task packets",
            ))

        # Denominators for coverage & verification SLOs (None + reason if unavailable)
        inv_lines = cov.get("total_inventoried_lines")
        dim_lines = cov.get("dimension_covered_lines") or {}
        dim_unknown = cov.get("dimension_unknown") or {}

        def _ratio(num: Optional[float], den: Optional[float], missing_reason: str) -> Dict[str, Any]:
            if num is None or den is None or den <= 0:
                return {"value": None, "status": "unknown", "reason": missing_reason}
            return {"value": round(float(num) / float(den), 4), "status": "computed", "reason": None}

        ctx_lines = None if dim_unknown.get("context_supplied") else dim_lines.get("context_supplied")
        obs_lines = None if dim_unknown.get("observed_read", True) else dim_lines.get("observed_read")
        six_ten = cost.get("six_ten_metrics") or {}

        verified_cnt = sum(
            1 for f in findings_list if f.get("verdict") in ("confirmed", "rejected", "needs_validation")
        )
        total_cand_or_find = len(findings_list)

        def _norm_metric(v: Optional[Dict[str, Any]]) -> Dict[str, Any]:
            """Caller-supplied six-ten dicts always gain a reason key (B4)."""
            d = dict(v or {})
            if "reason" not in d:
                d["reason"] = None
            return d

        slos: Dict[str, Dict[str, Any]] = {
            "context_coverage_ratio": _ratio(
                ctx_lines, inv_lines, "context_supplied or inventoried lines unavailable"
            ),
            "observed_read_coverage_ratio": _ratio(
                obs_lines, inv_lines, "observed_read telemetry missing or unknown"
            ),
            "finding_verification_ratio": _ratio(
                verified_cnt if findings_list else None,
                total_cand_or_find if findings_list else None,
                "no findings recorded to compute verification ratio",
            ),
            "hunt_share_of_executed": _norm_metric(
                six_ten.get("hunt_share_of_executed")
                or {"value": None, "status": "unknown", "reason": "executed counts unavailable"}
            ),
            "verify_tasks_per_candidate": _norm_metric(
                six_ten.get("verify_tasks_per_candidate")
                or {"value": None, "status": "unknown", "reason": "candidate or verify counts unavailable"}
            ),
            "invalid_task_ratio": _norm_metric(
                six_ten.get("invalid_task_ratio")
                or {"value": None, "status": "unknown", "reason": "executed counts unavailable"}
            ),
            "usage_task_coverage_ratio": _norm_metric(
                six_ten.get("usage_task_coverage_ratio")
                or {"value": None, "status": "unknown", "reason": "usage_missing: host telemetry not recorded"}
            ),
        }

        # Telemetry token count missing -> strictly None + reason
        total_tokens = cost.get("total_tokens")
        if total_tokens is None:
            slos["token_total"] = {
                "value": None,
                "status": "unknown",
                "reason": str(cost.get("unavailable_reason") or "usage_missing: token counts not recorded"),
            }
        else:
            # 2026-12-12 review: a partial-coverage sum is a known SUBTOTAL —
            # portable consumers get the basis in the reason, never a bare
            # total that pretends full telemetry coverage.
            basis = cost.get("token_basis_reason")
            tok_status = "subtotal" if cost.get("token_availability") == "subtotal" else "computed"
            slos["token_total"] = {
                "value": total_tokens,
                "status": tok_status,
                "reason": (str(basis)[:64] if basis else None),
            }

        # SDR21-038: protocol overhead ratio (≤15%) & empty-receipt size (≤1KB).
        # Overhead is an explicitly-labeled estimate: fixed prompt segments are
        # deterministic template text (~4,000 tokens/packet at ~4 chars/token);
        # per-attempt prompt/input token split is not recorded by host telemetry,
        # so this is never presented as a measured value.
        poi = protocol_overhead_inputs or (stats.get("protocol_overhead_inputs") or {})
        fixed_tok = poi.get("fixed_prompt_tokens")
        executed_tasks = poi.get("executed_tasks")
        empty_receipts = list(empty_receipt_bytes) if empty_receipt_bytes is not None else list(stats.get("empty_receipt_bytes") or [])
        if (
            isinstance(fixed_tok, int) and fixed_tok > 0
            and isinstance(executed_tasks, int) and executed_tasks > 0
            and isinstance(total_tokens, (int, float)) and total_tokens > 0
        ):
            slos["protocol_overhead_ratio"] = {
                "value": round((fixed_tok * executed_tasks) / total_tokens, 4),
                "status": "estimated",
                "reason": (
                    "fixed-prompt segment estimate (deterministic template tokens per packet); "
                    "host telemetry does not split prompt vs context tokens per attempt"
                ),
                "target": "<= 0.15",
            }
        else:
            slos["protocol_overhead_ratio"] = {
                "value": None, "status": "unknown",
                "reason": "fixed-prompt estimate inputs or total token telemetry unavailable",
                "target": "<= 0.15",
            }
        if empty_receipts:
            slos["empty_receipt_max_bytes"] = {
                "value": max(int(b) for b in empty_receipts),
                "status": "computed",
                "reason": None,
                "target": "<= 1024",
            }
        else:
            slos["empty_receipt_max_bytes"] = {
                "value": None, "status": "unknown",
                "reason": "no zero-candidate worker receipt recorded this run",
                "target": "<= 1024",
            }

        # Programmatic SLO target benchmarking: numeric values with a declared
        # target get an explicit within/breach flag (never silently green).
        slos.setdefault("hunt_share_of_executed", {})["target"] = ">= 0.6"
        slos.setdefault("verify_tasks_per_candidate", {})["target"] = "<= 1.3"
        slos.setdefault("invalid_task_ratio", {})["target"] = "<= 0.05"
        for entry in slos.values():
            val = entry.get("value")
            tgt = entry.get("target")
            if isinstance(val, (int, float)) and isinstance(tgt, str):
                op, _, num = tgt.partition(" ")
                try:
                    bound = float(num)
                except ValueError:
                    continue
                if op == "<=":
                    entry["target_status"] = "within_target" if val <= bound else "breached"
                elif op == ">=":
                    entry["target_status"] = "within_target" if val >= bound else "breached"

        # Per-parse-fidelity confirmation rates
        raw_fid = dict(fidelity_stats or stats.get("by_fidelity") or {})
        if not raw_fid and findings_list:
            for f in findings_list:
                fid_key = str(f.get("parse_fidelity") or "heuristic_regex")
                bucket = raw_fid.setdefault(fid_key, {"candidates": 0, "confirmed": 0})
                bucket["candidates"] += 1
                if f.get("verdict") == "confirmed":
                    bucket["confirmed"] += 1

        by_fidelity: Dict[str, Dict[str, Any]] = {}
        for fid_name in ("ast_exact", "tool_assisted", "heuristic_regex"):
            st = raw_fid.get(fid_name) or {}
            cands = st.get("candidates")
            confs = st.get("confirmed")
            if cands is None or cands == 0:
                by_fidelity[fid_name] = {
                    "candidates": cands,
                    "confirmed": confs,
                    "confirmation_rate": None,
                    "reason": f"no candidates evaluated under fidelity '{fid_name}'",
                }
            else:
                by_fidelity[fid_name] = {
                    "candidates": int(cands),
                    "confirmed": int(confs or 0),
                    "confirmation_rate": round(int(confs or 0) / int(cands), 4),
                    "reason": None,
                }

        # SDR21-038: rejection reason distribution (Layer B1 only — free-text
        # reasons never enter the B2 portable whitelist).
        rejection_reasons: Dict[str, int] = {}
        for f in findings_list:
            if f.get("verdict") != "rejected":
                continue
            ce = f.get("counter_evidence") if isinstance(f.get("counter_evidence"), dict) else {}
            reason = str(ce.get("rationale") or ce.get("reason") or "").strip()
            if not reason:
                blockers = f.get("blockers") or []
                reason = "; ".join(str(b) for b in blockers if str(b).strip())
            reason = reason[:120] or "unspecified"
            rejection_reasons[reason] = rejection_reasons.get(reason, 0) + 1
        rejection_distribution = [
            {"reason": reason, "count": count}
            for reason, count in sorted(
                rejection_reasons.items(), key=lambda kv: (-kv[1], kv[0])
            )
        ]

        # SDR21-038: card-coverage audit (cited vs active catalog; zero-output
        # = catalog cards never cited in this run). Unknown-honest when the
        # caller did not supply the catalog/citation inputs.
        catalog_ids = stats.get("card_catalog_ids")
        cited_ids = stats.get("cited_card_ids")
        if isinstance(catalog_ids, list) and isinstance(cited_ids, list):
            catalog_set = {str(c) for c in catalog_ids if str(c).strip()}
            # `other:<tag>` citations are out-of-catalog by design (SR-003):
            # counted separately via cited_other_tag_count, never as catalog cites.
            cited_set = {
                str(c) for c in cited_ids
                if str(c).strip() and not str(c).startswith("other:")
            }
            zero_output = sorted(catalog_set - cited_set)
            uncataloged = sorted(cited_set - catalog_set)
            card_coverage: Dict[str, Any] = {
                "status": "computed",
                "catalog_active": len(catalog_set),
                "cited_distinct": len(cited_set),
                "zero_output_count": len(zero_output),
                "zero_output_cards": zero_output,
                "cited_uncataloged": uncataloged,
                "cited_other_tag_count": int(stats.get("cited_other_tag_count") or 0),
            }
        else:
            card_coverage = {
                "status": "unknown",
                "reason": "card catalog / citation inputs not supplied",
            }

        # SDR21-038: retry/quarantine loss line passes through from cost metrics.
        retry_loss = (cost or {}).get("retry_quarantine_loss") or {
            "status": "unknown",
            "reason": "cost metrics unavailable",
        }

        sk_review_doc: Dict[str, Any] = {
            "schema_version": "2.1",
            "run_id": run_id,
            "generation_id": generation_id,
            "run_state": run_state,
            "anomalies": anomalies,
            "slo_metrics": slos,
            "by_fidelity": by_fidelity,
            "untrusted_derived_injection_alerts": injection_alerts,
            "telemetry_missing_reasons": {
                k: v.get("reason")
                for k, v in slos.items()
                if v.get("value") is None and v.get("reason")
            },
            "rejection_reason_distribution": rejection_distribution,
            "card_coverage": card_coverage,
            "retry_quarantine_loss": retry_loss,
        }

        # Layer B2 portable partials (V2.1 dossier_export.schema.json
        # #/$defs/portable_review). Only aggregate statistics leave the run:
        # nullable metrics (null + reason, never fabricated 0), verdict counts,
        # and rule-aggregated injection alerts. Identity fields (run_id_digest,
        # skill/knowledge_version, report_generation_id, revision) are assembled
        # by the ReportGenerator, which owns the generation context.
        raw_portable: Dict[str, Any] = {
            "export_locked": True,
            # Aggregate coverage statistics consumed by consolidate_runs /
            # report --merge-runs (numbers only; missing stays null). Without
            # this key every merged partition reported coverage ratio None
            # and zero-cited detection never fired.
            "coverage": {
                "context_coverage_ratio": slos["context_coverage_ratio"].get("value"),
                "cards_cited_distinct": (
                    len({
                        c for c in stats["cited_card_ids"]
                        if isinstance(c, str) and c and not c.startswith("other:")
                    })
                    if isinstance(stats.get("cited_card_ids"), list)
                    else None
                ),
            },
            "metrics": {
                k: (
                    # B4: a nullable metric ALWAYS carries its reason — the
                    # reason documents WHY the value is unknown; dropping it
                    # when falsy erased the distinction between "known zero"
                    # and "unmeasured".
                    {"value": v.get("value"), "reason": (str(v["reason"]) if v.get("reason") is not None else None)}
                )
                for k, v in slos.items()
            },
            "findings_summary": {
                "confirmed": sum(1 for f in findings_list if f.get("verdict") == "confirmed"),
                "needs_validation": sum(1 for f in findings_list if f.get("verdict") == "needs_validation"),
                "rejected": sum(1 for f in findings_list if f.get("verdict") == "rejected"),
                "unverified": sum(1 for f in findings_list if f.get("verdict") == "unverified"),
            },
            "injection_alerts": (
                [{"rule_id": "untrusted_derived_injection", "count": len(injection_alerts)}]
                if injection_alerts
                else []
            ),
        }
        portable_doc = SecretMasker().sanitize_layer_b2(raw_portable, lock_export=True)
        return sk_review_doc, portable_doc


class SelfReview(SelfReviewCollector):
    """V2.1 alias for SelfReviewCollector exposing ``metrics()`` (SD §4.9)."""
