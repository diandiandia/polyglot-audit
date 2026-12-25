"""Release gate evaluator for GATE-01..GATE-07 (SWR21-025 / SDR21-043).

Aggregates evidence produced by unified testing (capability matrix, test
results, evidence files) into per-gate GateResult verdicts, using the same
GateResult contract as the runtime G0..G4 gates (contracts.gates, read-only
import).

Design source: docs/design/SYSTEM_DESIGN_V2_1.md §4.3 二 & docs/RELEASE-CHECKLIST.md.
Behavioral rules (SWR21-025 / SDR21-043):
- Every GATE-01..07 yields pass / fail / not_applicable + reason
  (not_applicable always carries an explicit reason).
- Any required capability whose state is "unknown" is treated as NOT supported:
  the gate fails and the release conclusion is blocked. Unverified capabilities
  are never silently promoted to supported.
- GATE-03 evidence carrying ``status: "downgrade_documented"`` (a MEASURED
  usage-telemetry unavailability with the honest degradation archived) is NOT a
  pass: no such GateResult status exists, so the most conservative existing
  verdict (fail) is emitted and the reason names the release-note requirement
  (``release_note_required``). Closing the gate via the required release note
  is a design-review decision — the evaluator never relaxes the semantics to
  let a documented downgrade through.
- The aggregate verdict ("release_allowed") is False whenever any gate is not
  pass (fail, unknown-evidence fail, or not_applicable); the blocking reasons
  are reported explicitly. Fail-closed: an unverified or explicitly deferred
  gate never lets a release through.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2 (SWR21-025)
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.1a / SYSTEM_DESIGN_V2_1.md §4.3 二
# SWR21-025  GATE-01~07 证据汇总与发布检查；未知能力不标支持
# 状态以统一测试结论为准；未实测能力保持 unknown。
#

from __future__ import annotations
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from auditkit.contracts.errors import InvalidInputError
from auditkit.contracts.gates import GATE_STATUSES, GateCheck

# Evidence entry: either an inline dict or a path to a JSON evidence file.
EvidenceEntry = Union[Dict[str, Any], str, Path, None]

VALID_ENTRY_STATUSES = ("pass", "fail", "unknown", "not_applicable")

GATE_IDS = ("GATE-01", "GATE-02", "GATE-03", "GATE-04", "GATE-05", "GATE-06", "GATE-07")

L1_L5_LAYERS = (
    "L1_deterministic",
    "L2_fault_recovery",
    "L3_security_adversarial",
    "L4_holdout_scale",
    "L5_real_cli",
)

NON_CERTIFICATION_NOTICE = (
    "门禁通过仅证明流程完整与账实自洽，不构成零漏洞证明或安全合规认证（gate pass != zero bugs）；"
    "任何必需能力或验证层级未实测（unknown）时强制阻断对应支持声明。"
)


@dataclass
class ReleaseGateVerdict:
    """Release gate result structure for GATE-01..GATE-07 (compatible with GateVerdict dict shape)."""

    gate_id: str
    status: str
    checks: List[GateCheck] = field(default_factory=list)
    revision: int = 0
    reason: Optional[str] = None
    evidence_refs: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.gate_id not in GATE_IDS:
            raise InvalidInputError(f"Unknown release gate '{self.gate_id}'; must be one of {list(GATE_IDS)}")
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

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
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


GateResult = ReleaseGateVerdict

GATE_DESCRIPTIONS: Dict[str, str] = {
    "GATE-01": "明确受支持的 Claude/Codex 版本，并在真实宿主验证结构化结果、配置加载、委派、只读/执行/网络和认证。",
    "GATE-02": "用并发/崩溃/迟到提交及快照竞态夹具验证一致性，给出文件系统适用范围。",
    "GATE-03": "以宿主证据证明 token/费用最坏上限和用量完整性，或只发布明确的软预算/任务预算模式。",
    "GATE-04": "逐语言评审 160 类的公开依据、适用性和正反例，实际测量跨单元与留出语料。",
    "GATE-05": "在规定机器、文件分布、预算及统计口径下测量性能、成本与覆盖；公布缺失数据。",
    "GATE-06": "明确导出字段、敏感性、人工审核责任和失败关闭行为；以合成反例测试。",
    "GATE-07": "选定受支持 Python 下限、JSON Schema 子集与 CLI/MCP 接口版本并通过兼容测试。",
}


def _load_entry(entry: EvidenceEntry, gate_id: str) -> Dict[str, Any]:
    """Normalize an evidence entry (inline dict or JSON file path) to a dict.

    Requirements: SWR-026(证据缺失unknown) / DSR-051(缺证据不标支持)
    """
    if entry is None:
        return {"status": "unknown", "summary": f"{gate_id}: 未提供证据"}
    if isinstance(entry, (str, Path)):
        p = Path(entry)
        if not p.exists():
            return {"status": "unknown", "summary": f"{gate_id}: 证据文件不存在: {p}"}
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as ex:
            return {"status": "unknown", "summary": f"{gate_id}: 证据文件不可解析: {ex}"}
        if not isinstance(data, dict):
            return {"status": "unknown", "summary": f"{gate_id}: 证据文件顶层必须是 JSON 对象"}
        return data
    if isinstance(entry, dict):
        return dict(entry)
    raise InvalidInputError(f"{gate_id}: 不支持的证据类型 {type(entry).__name__}")


class ReleaseGateEvaluator:
    """Evaluates release gates GATE-01..GATE-07 against unified-test evidence."""

    def __init__(self, evidence: Optional[Dict[str, Any]] = None) -> None:
        """Hold the unified-test evidence bundle for GATE-01..07 evaluation.

        Requirements: SWR-026(发布门禁) / DSR-051(证据汇总)
        """
        self.evidence: Dict[str, Any] = dict(evidence or {})

    # -- evidence accessors ---------------------------------------------------

    def _gate_evidence(self, gate_id: str) -> Dict[str, Any]:
        """Load one gate's evidence entry (missing becomes unknown).

        Requirements: SWR-026(门禁证据) / DSR-051(support)
        """
        return _load_entry(self.evidence.get(gate_id), gate_id)

    def _requirement_evidence(self, key: str) -> Dict[str, Any]:
        """Load a named supporting-evidence entry (compatibility tests, ...).

        Requirements: SWR-026(佐证证据) / DSR-051(support)
        """
        return _load_entry(self.evidence.get(key), key)

    @staticmethod
    def _entry_status(data: Dict[str, Any]) -> str:
        """Normalize an entry status; unrecognized values fall to unknown.

        Requirements: SWR-026(未知不标支持) / DSR-051(状态收敛)
        """
        status = str(data.get("status", "unknown")).lower()
        return status if status in VALID_ENTRY_STATUSES else "unknown"

    # -- per-gate checks ------------------------------------------------------

    def check_gate_01(self) -> GateResult:
        """Host support matrix: real-host verified versions + capabilities.

        Any required capability that is unknown/unverified means the host
        combination is NOT supported (blocking, per the design review).

        Requirements: SWR-026(发布门禁), SWR-023(宿主实测) / DSR-051(unknown不标支持)
        """
        gate_id = "GATE-01"
        data = self._gate_evidence(gate_id)
        matrix = data.get("capability_matrix") or self.evidence.get("capability_matrix") or {}
        checks: List[GateCheck] = []
        if not matrix:
            checks.append(GateCheck(
                "GATE-01-a", "Capability matrix present", "fail",
                "未提供宿主能力矩阵（capability_matrix）；未验证的组合不标受支持",
            ))
            return GateResult(gate_id, "fail", checks, 0, "无能力矩阵证据")

        blocking: List[str] = []
        for host, caps in sorted(matrix.items()):
            if not isinstance(caps, dict):
                blocking.append(f"{host}: 能力矩阵条目格式无效")
                continue
            for cap, state in sorted(caps.items()):
                state_s = str(state).lower()
                if state_s in ("unknown", "unverified", "not_verified"):
                    blocking.append(f"{host}.{cap}=unknown")
                elif state_s not in ("verified", "pass", "enforced", "supported"):
                    blocking.append(f"{host}.{cap}={state_s}")
        if blocking:
            checks.append(GateCheck(
                "GATE-01-b", "Real-host capability verification", "fail",
                "必需能力未在真实宿主验证（unknown 不标支持）: " + ", ".join(blocking),
            ))
            return GateResult(gate_id, "fail", checks, 0, "存在 unknown/unverified 必需能力")

        checks.append(GateCheck(
            "GATE-01-b", "Real-host capability verification", "pass",
            "全部必需能力在真实宿主验证通过",
        ))
        return GateResult(gate_id, "pass", checks, 0, data.get("summary"))

    def check_gate_03(self) -> GateResult:
        """GATE-03: hard token/cost caps + usage integrity, or explicit soft budget.

        Honest-degradation branch (SD §5.2 / P2.1a): evidence with
        ``status: "downgrade_documented"`` records a MEASURED usage-telemetry
        unavailability (e.g. real-run 26/26 attempts returned no usage block,
        SR-020/DSR-033) with the honest degradation archived. That is
        faithfully reported, not scored: ``pass_with_documented_downgrade``
        does not exist in the GateResult enum (pass/fail/not_applicable), so
        the most conservative existing verdict — ``fail`` — is emitted and
        the reason states the release-note requirement. The gate can only
        close by actually publishing the explicit soft-budget/task-budget
        mode (the release note), a decision that belongs to the design
        review; hard token/cost claims remain unsupported either way.

        Any other recognized status keeps the generic single-evidence
        semantics (pass/fail/unknown fail-closed), so no existing behavior is
        relaxed.

        Requirements: SWR-026(发布门禁) / DSR-051(未知不标支持), SR-020/DSR-033,
        SD §5.2(明确降级), P2.1a
        """
        gate_id = "GATE-03"
        data = self._gate_evidence(gate_id)
        raw_status = str(data.get("status", "")).strip().lower()
        if raw_status == "downgrade_documented":
            note_required = data.get("release_note_required")
            reason = (
                "用量遥测已实测不可用并诚实降级归档"
                f"（attempts_total={data.get('attempts_total', 'unknown')}, "
                f"availability={data.get('availability_distribution') or {}}）；"
                "按 SD §5.2 只能以明确的软预算/任务预算模式发布，发布说明为关闭前置"
                f"（release_note_required={note_required}）——token/费用硬预算主张仍无证据，"
                "未经发布说明与设计审查确认不得放行发布。"
            )
            checks = [GateCheck(
                "GATE-03-a", "Token/费用最坏上限与用量完整性（或明确降级）", "fail", reason,
            )]
            return GateResult(gate_id, "fail", checks, 0, reason)
        return self.check_generic(gate_id, GATE_DESCRIPTIONS[gate_id])

    def check_generic(self, gate_id: str, check_name: str) -> GateResult:
        """Generic single-evidence gate: status comes from the gate's evidence entry.

        Requirements: SWR-026(门禁三态) / DSR-051(NA必有理由), DSR-022(契约一致)
        """
        data = self._gate_evidence(gate_id)
        status = self._entry_status(data)
        summary = str(data.get("summary") or "")
        checks: List[GateCheck] = []
        if status == "pass":
            checks.append(GateCheck(f"{gate_id}-a", check_name, "pass", summary or "证据通过"))
            return GateResult(gate_id, "pass", checks, 0, data.get("summary"))
        if status == "not_applicable":
            reason = summary or f"{gate_id} 标记为 not_applicable"
            checks.append(GateCheck(f"{gate_id}-a", check_name, "not_applicable", reason))
            return GateResult(gate_id, "not_applicable", checks, 0, reason)
        if status == "fail":
            reason = summary or f"{gate_id} 证据为 fail"
            checks.append(GateCheck(f"{gate_id}-a", check_name, "fail", reason))
            return GateResult(gate_id, "fail", checks, 0, reason)
        # unknown / missing evidence: never silently supported
        reason = summary or f"{gate_id} 证据缺失或状态 unknown；不支持/阻止发布"
        checks.append(GateCheck(f"{gate_id}-a", check_name, "fail", reason))
        return GateResult(gate_id, "fail", checks, 0, reason)

    def check_gate_07(self) -> GateResult:
        """Supported Python floor, JSON Schema subset, CLI/MCP interface versions.

        Additionally cross-checks test_results["compatibility"] when provided:
        an explicit fail there overrides an otherwise passing evidence entry.

        Requirements: SWR-026(发布门禁), SWR-024(版本下限) / DSR-051(兼容必过)
        """
        gate_id = "GATE-07"
        result = self.check_generic(gate_id, "Python 下限 / Schema 子集 / CLI+MCP 接口版本")
        compat = self._requirement_evidence("compatibility_tests")
        compat_status = self._entry_status(compat)
        if compat_status == "fail":
            reason = str(compat.get("summary") or "兼容测试失败")
            result.checks.append(GateCheck("GATE-07-b", "Compatibility test suite", "fail", reason))
            return GateResult(gate_id, "fail", result.checks, 0, reason)
        if compat_status == "unknown":
            result.checks.append(GateCheck(
                "GATE-07-b", "Compatibility test suite", "fail",
                "兼容测试证据缺失或 unknown；未测版本不公布为支持",
            ))
            return GateResult(gate_id, "fail", result.checks, 0, "兼容测试证据缺失")
        if compat_status == "not_applicable":
            reason = str(compat.get("summary") or "兼容测试标记为 not_applicable")
            result.checks.append(GateCheck("GATE-07-b", "Compatibility test suite", "not_applicable", reason))
            return GateResult(gate_id, "not_applicable", result.checks, 0, reason)
        result.checks.append(GateCheck("GATE-07-b", "Compatibility test suite", "pass",
                                      str(compat.get("summary") or "兼容测试通过")))
        return result

    # -- aggregate ------------------------------------------------------------

    def evaluate_gate(self, gate_id: str) -> GateResult:
        """Evaluate a single release gate by id.

        Requirements: SWR-026(按门禁评估) / DSR-051(未知门禁拒绝)
        """
        if gate_id not in GATE_IDS:
            raise InvalidInputError(f"Unknown release gate id '{gate_id}'")
        if gate_id == "GATE-01":
            return self.check_gate_01()
        if gate_id == "GATE-03":
            return self.check_gate_03()
        if gate_id == "GATE-07":
            return self.check_gate_07()
        return self.check_generic(gate_id, GATE_DESCRIPTIONS[gate_id])

    def evaluate_all(self, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Evaluate all release gates and produce the release conclusion.

        Returns a dict with per-gate GateResult dicts, the overall verdict and
        blocking reasons. Any gate that is not pass blocks the release —
        including not_applicable, which requires (and always has) an explicit
        reason (DSR-022) and is listed as blocking so deferred gates can never
        be silently promoted into an allowed release.

        Requirements: SWR-026(发布结论) / DSR-051(阻塞明示), DSR-022(NA理由)
        """
        if evidence is not None:
            self.evidence = dict(evidence)

        gate_results: List[GateResult] = [self.evaluate_gate(g) for g in GATE_IDS]
        blocking: List[str] = []
        for res in gate_results:
            if res.status == "pass":
                continue
            reason = res.reason or ""
            detail = "; ".join(c.message for c in res.checks if c.status != "pass")
            if detail and detail == reason:
                combined = reason
            else:
                combined = " — ".join(part for part in (reason, detail) if part) or res.status
            blocking.append(f"{res.gate_id}: {res.status} — {combined}")

        blocked_capabilities: List[str] = []
        cap_matrix = (
            (self._gate_evidence("GATE-01").get("capability_matrix"))
            or self.evidence.get("capability_matrix")
            or {}
        )
        for host, caps in sorted(cap_matrix.items()) if isinstance(cap_matrix, dict) else ():
            if not isinstance(caps, dict):
                blocked_capabilities.append(f"{host}:invalid")
                continue
            for cap, st in sorted(caps.items()):
                st_s = str(st).lower()
                if st_s not in ("verified", "pass", "enforced", "supported"):
                    blocked_capabilities.append(f"{host}.{cap}={st_s}")

        l1_l5_summary: Dict[str, Dict[str, Any]] = {}
        l1_l5_input = self.evidence.get("l1_l5_layers")
        if isinstance(l1_l5_input, dict):
            for layer in L1_L5_LAYERS:
                raw_item = l1_l5_input.get(layer)
                item = raw_item if isinstance(raw_item, dict) else {"status": "unknown"}
                st = str(item.get("status", "unknown")).lower()
                l1_l5_summary[layer] = {
                    "status": st if st in ("pass", "fail", "unknown") else "unknown",
                    "summary": str(item.get("summary") or ""),
                }
                if l1_l5_summary[layer]["status"] != "pass":
                    blocking.append(f"{layer}: {l1_l5_summary[layer]['status']} — 未验证层阻断支持声明")
        else:
            missing_reason = (
                "未提供 l1_l5_layers 五层验证证据"
                if l1_l5_input is None
                else f"l1_l5_layers 格式无效 ({type(l1_l5_input).__name__})"
            )
            for layer in L1_L5_LAYERS:
                l1_l5_summary[layer] = {
                    "status": "unknown",
                    "summary": missing_reason,
                }
                blocking.append(f"{layer}: unknown — {missing_reason}，未验证层阻断支持声明")

        release_allowed = not blocking and not blocked_capabilities
        verdict = (
            "release_allowed"
            if release_allowed
            else "release_blocked"
        )
        return {
            "schema_version": "2.1",
            "verdict": verdict,
            "release_allowed": release_allowed,
            "support_claims_blocked": bool(blocked_capabilities or not release_allowed),
            "blocked_capabilities": blocked_capabilities,
            "gates": [res.to_dict() for res in gate_results],
            "l1_l5_summary": l1_l5_summary,
            "blocking": blocking,
            "disclaimer": NON_CERTIFICATION_NOTICE,
            "conclusion": (
                "全部发布门禁通过，允许发布（注意：门禁通过≠零漏洞或安全认证）。"
                if release_allowed
                else "发布被阻止：存在 fail/unknown 门禁或未验证（unknown）必需能力；相应组合不标受支持。"
            ),
        }
