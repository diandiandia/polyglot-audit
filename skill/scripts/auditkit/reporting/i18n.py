"""Minimal report i18n: zh/en label dictionaries with fallback.

Implements DSR-068 / SWR-012:
- ``ReportGenerator`` stores ``report_language``; without this module all
  headings and status copy were hard-coded Chinese regardless of the setting.
- ``en`` is the default report language; an unknown language falls back to
  ``zh`` and the fallback is both logged and surfaced in the report header.
- Standard library only.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-012  主报告、结果、未决、覆盖、轨迹、成本与终态渲染；中断/预算耗尽输出不完整报告
#   绑定实现: DSR-068
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import logging
from typing import Dict

_logger = logging.getLogger("auditkit.reporting.i18n")

SUPPORTED_LANGUAGES = ("en", "zh")
DEFAULT_LANGUAGE = "en"
FALLBACK_LANGUAGE = "zh"

# Terminal run state copy (DSR-068: status text must follow report_language).
STATE_LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "complete": "complete",
        "incomplete": "incomplete (run interrupted or budget exhausted)",
        "paused": "paused",
        "finalizing": "finalizing",
        "adjudicating": "adjudicating",
        "salvaged_from_corrupt": "salvaged_from_corrupt (INCOMPLETE: recovered from corrupt ledger)",
        "unknown": "unknown state",
    },
    "zh": {
        "complete": "完整（计划范围处理与门禁对账完成；不代表无漏洞）",
        "incomplete": "不完整（运行中断或预算耗尽；未处理部分已在缺口中如实列出）",
        "paused": "已暂停 (paused)",
        "finalizing": "收尾中 (finalizing)",
        "adjudicating": "裁决复核中 (adjudicating)",
        "salvaged_from_corrupt": "从损坏账本抢救恢复 (salvaged_from_corrupt：不得宣称完整)",
        "unknown": "未知状态 (unknown)",
    },
}

LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "report_title": "# Source Code Security Audit Report",
        "run_id": "Run ID",
        "snapshot_id": "Snapshot ID",
        "status": "Status",
        "generation": "Generation",
        "language_note": "Language",
        "confirmed_findings": "Confirmed Findings",
        "terminal_gaps": "Terminal Coverage Gaps",
        "no_terminal_gaps": "none disclosed (empty gap list is shown explicitly, never omitted)",
        # RUN-LESSONS D3b/D2-A: complete-with-residual label + half-chain stratification.
        "complete_residual_label": "Complete (with residual disclosure)",
        "half_chain_frontier": "frontier",
        "half_chain_sink_probe": "sink_probe",
        "coverage_trail": "accounting-trail entries",
        "gaps_full_list": "full list: COVERAGE.md 'Coverage holes'",
        "needs_validation": "Needs Validation",
        "unverified_count": "Unverified Candidates",
        "findings_summary": "## 1. Findings Summary",
        "col_id": "ID",
        "col_urgency": "Urgency",
        "col_severity": "Severity",
        "col_issue": "Issue Class",
        "col_title": "Title",
        "col_location": "Location",
        "no_confirmed": "No confirmed high-risk security findings.",
        "detailed_findings": "## 2. Detailed Findings",
        "verdict": "Verdict",
        "evidence_level": "Evidence Level",
        "severity": "Severity",
        "taint_path": "**Taint Path:**",
        "guards": "Guards",
        "guards_none": "none recorded on the studied path (guard absence is NOT claimed)",
        "attacker": "Attacker",
        "preconditions": "Attack Preconditions",
        "preconditions_none": "none recorded",
        "exploitability": "Exploitability",
        "remediation": "**Remediation**",
        "regression_test": "- **Regression Test**",
        "limitations": "## 3. Limitations & Scope",
        "limitation_static": "- Findings are graded by claim strength (confirmed = E2; pending/rejected/unverified = E1). The verification means actually used are recorded per finding in its evidence steps -- this report makes no run-level static/dynamic summary assertion (RUN-LESSONS: an unconditional \"no dynamic reproduction\" claim was falsified by a real run whose verification recorded end-to-end dynamic reproduction).",
        "limitation_env": "- External environment variables and cloud-specific deployment topology may change actual path reachability.",
        "limitation_secrets": "- Secret redaction covers only known credential patterns (API keys, bearer tokens, passwords, private keys). Secrets in unrecognized formats may remain in this report; manually review before distribution. Unrecognized-secret risk is explicitly acknowledged.",
        "needs_val_title": "# Needs Validation Items",
        "total_items": "Total items",
        "no_needs_val": "No pending external validation items.",
        "priority": "Priority",
        "blockers": "**Blockers**",
        "validation_plan": "**Validation Plan**",
        "unverified_items": "Unverified Candidates",
        "half_chain_section": "## Unconnected Half-Chains (Frontier / Dangling Sink)",
        "half_chain_none": "No unconnected half-chain records.",
        "half_chain_note": "Records below were reported by hunt workers but never paired by the run-level connector; they are hypotheses, not findings (DSR-058).",
        "col_record_kind": "Kind",
        "col_record_id": "Record ID",
        "col_boundary": "Boundary",
        "col_symbol": "Symbol",
        "col_source_task": "Source Task",
        "unverified_section": "## Unverified Candidates",
        "unverified_none": "No unverified candidates.",
        "unverified_reason_label": "**Unverified reason**",
        "verify_task_state": "Verify task state",
        "coverage_title": "# Audit Coverage Report",
        "total_files": "Total Files",
        "inventoried_lines": "Inventoried Lines",
        "dim_coverage": "## Multi-Dimensional Coverage",
        "col_dimension": "Dimension",
        "col_covered": "Covered Lines",
        "dim_legend": "Dimension semantics",
        "col_pct": "Coverage",
        "trail_title": "# Audit Trail",
        "total_events": "Total events",
        "timeline": "## 1. State Event Timeline",
        "col_rev": "Rev",
        "col_time": "Time",
        "col_actor": "Actor",
        "col_event": "Event Type",
        "provenance": "## 2. Finding Provenance",
        "prov_hunt": "Hunt Tasks",
        "prov_verify": "Verify Tasks",
        "cost_title": "# Cost & Telemetry Report",
        "total_tasks": "Total Enqueued Tasks",
        "total_tasks_executed": "Total Executed Tasks",
        "executed_not_recorded": (
            "executed count not recorded by this caller; the enqueued total is shown instead"
        ),
        "retries": "Retries",
        "tasks_per_kloc": "Tasks/kLOC",
        "tasks_per_finding": "Tasks per Confirmed Finding",
        "token_status": "Token Metering Status",
        "unavailable_reason": "Unavailable Reason",
        "cache_section": "## Cache & Protocol Overhead",
        "cache_hits": "Cache Hits",
        "protocol_overhead": "Protocol Overhead (tasks)",
        "m_protocol_overhead_ratio": "Protocol Overhead Ratio (SLO <= 15%)",
        "m_empty_receipt_bytes": "Max No-Findings Receipt (bytes, SLO <= 1024)",
        "non_computable": "non-computable",
        "unavailable": "unavailable",
        "stage_breakdown": "## Stage Breakdown",
        "metrics_six_ten": "## Design Metrics (SYSTEM_DESIGN section 6.10)",
        "rejection_distribution": "Rejection Reason Distribution",
        "card_coverage": "Knowledge Card Coverage",
        "cards_catalog_active": "Active catalog cards",
        "cards_cited_distinct": "Distinct cards cited",
        "cards_zero_output": "Zero-output cards (never cited)",
        "cards_zero_output_list": "Zero-output card ids",
        "cards_uncataloged": "Cited ids outside the catalog",
        "cards_other_tag": "other:<tag> citations",
        "retry_quarantine_loss": "Retry / Quarantine Loss (SDR21-038)",
        "m_loss_executed_tasks": "Executed tasks",
        "m_loss_retried_tasks": "Retried tasks (>1 attempt)",
        "m_loss_redo_tasks": "Redo tasks (retried then completed)",
        "m_loss_quarantined_tasks": "Quarantined tasks",
        "m_redo_rate": "Redo rate (retried-then-completed / executed, SLO <= 3%)",
        "m_hunt_share": "Review (hunt) share of executed tasks",
        "m_verify_per_candidate": "Verify tasks per candidate",
        "m_invalid_ratio": "Invalid task ratio (quarantined+failed / executed)",
        "m_usage_coverage": "Tasks with usage telemetry",
        "col_metric": "Metric",
        "col_value": "Value",
        "col_status": "Status",
        "col_stage": "Stage",
        "col_tasks": "Tasks",
        "review_title": "# Skill Self-Review",
        "total_anomalies": "Total Anomalies Detected",
        "anomaly_list": "## Anomalies & Gaps",
        "no_anomalies": "No significant process or contract anomalies detected.",
        "impact": "Impact",
        "recommendation": "Recommendation",
        "unknown_note": "Unknown note",
        "local_dossier_note": "- This local self-review may reference the run dossier; the portable JSON export (`portable.json`) is whitelist-only, always generated on finalize, and locked against cross-repo export by default (`export_locked: true`).",
        "dashboard_heading": "## 0. Executive Dashboard (State / Fidelity / Coverage / Urgency)",
        "fidelity_label": "Parse Fidelity Distribution",
        "coverage_label": "Coverage Breakdown",
        "urgency_label": "Urgency Distribution",
        "salvaged_banner": "> **[WARNING] SALVAGED FROM CORRUPT LEDGER (`salvaged_from_corrupt`)**: Integrity recovery mode is active; completeness is explicitly NOT claimed and critical outputs require manual verification.",
        "offloaded_note": "Full step trace exceeds inline limit; offloaded to",
        "card_provenance": "Provenance",
        "card_provenance_none": "not recorded",
        "card_moved_note": "Main report size budget reached; full finding card moved to",
        "table_paged_note": "Summary table paged to attachment to honour the main-report byte budget:",
    },
    "zh": {
        "report_title": "# 源代码安全审计报告 (Source Code Security Audit Report)",
        "run_id": "Run ID",
        "snapshot_id": "Snapshot ID",
        "status": "状态 (Status)",
        "generation": "代次 (Generation)",
        "language_note": "报告语言 (Language)",
        "confirmed_findings": "已确认发现 (Confirmed Findings)",
        "terminal_gaps": "终态覆盖缺口 (Terminal Coverage Gaps)",
        "no_terminal_gaps": "无（空清单显式呈现，不省略）",
        # RUN-LESSONS D3b/D2-A：complete-with-residual 标签与半链分型。
        "complete_residual_label": "complete（含残差披露）",
        "half_chain_frontier": "frontier 型（探索前沿）",
        "half_chain_sink_probe": "sink_probe 型（带汇点探测证据）",
        "coverage_trail": "台账记账条目",
        "gaps_full_list": "完整清单见 COVERAGE.md『Coverage holes』",
        "needs_validation": "待验证 (Needs Validation)",
        "unverified_count": "未验证候选 (Unverified)",
        "findings_summary": "\n## 1. 发现总表 (Findings Summary)\n",
        "col_id": "ID",
        "col_urgency": "紧迫度",
        "col_severity": "严重度",
        "col_issue": "问题类",
        "col_title": "标题",
        "col_location": "位置",
        "no_confirmed": "未发现已确认的高危安全漏洞",
        "detailed_findings": "\n## 2. 详细发现明细 (Detailed Findings)\n",
        "verdict": "裁决 (Verdict)",
        "evidence_level": "证据等级",
        "severity": "严重度",
        "taint_path": "\n**数据流追踪 (Taint Path):**",
        "guards": "守卫 (Guards)",
        "guards_none": "研究路径上未记录守卫（不声称守卫不存在）",
        "attacker": "攻击者 (Attacker)",
        "preconditions": "攻击前提 (Attack Preconditions)",
        "preconditions_none": "未记录前提条件",
        "exploitability": "可利用性 (Exploitability)",
        "remediation": "**修复建议 (Remediation)**",
        "regression_test": "- **回归检验**",
        "limitations": "\n## 3. 审计局限与范围说明 (Limitations & Scope)",
        "limitation_static": "- 发现按主张强度分级（confirmed=E2；待验证/驳回/未执行=E1）。实际采用的验证手段以各发现记录的逐跳 steps 为准——报告级不对\"纯静态/含动态复现\"做汇总断言（RUN-LESSONS：无条件\"未经动态运行复现\"的样板曾被真实运行证伪——该次验证在 steps 中如实记录了端到端动态复现）。",
        "limitation_env": "- 外部环境变量、云端特定部署架构可能改变路径实际可达性。",
        "limitation_secrets": "- 秘密脱敏仅覆盖已知凭据模式（API key、Bearer token、密码、私钥等）；无法识别格式的秘密可能残留在报告中，存在泄露风险，分发前需人工复核。无法识别的秘密风险在此显式声明。",
        "needs_val_title": "# 待外部验证清单 (Needs Validation Items)",
        "total_items": "总条目",
        "no_needs_val": "当前无待外部验证事项。",
        "priority": "优先级",
        "blockers": "**阻断原因 (Blockers)**",
        "validation_plan": "**验证方案 (Validation Plan)**",
        "unverified_items": "未验证候选 (Unverified Candidates)",
        "half_chain_section": "\n## 未连接半链 (Unconnected Half-Chains: Frontier / Dangling Sink)\n",
        "half_chain_none": "当前无未连接半链记录。",
        "half_chain_note": "以下记录由 hunt worker 报告，但经 run 级汇聚后仍未被连接器配对；它们只是假设线索，不是发现 (DSR-058)。",
        "col_record_kind": "类型",
        "col_record_id": "记录 ID",
        "col_boundary": "边界",
        "col_symbol": "符号",
        "col_source_task": "来源任务",
        "unverified_section": "\n## 未验证候选 (Unverified Candidates)\n",
        "unverified_none": "当前无未验证候选。",
        "unverified_reason_label": "**未验证原因 (Unverified reason)**",
        "verify_task_state": "验证任务状态 (Verify task state)",
        "coverage_title": "# 审计覆盖率报告 (Coverage Report)",
        "total_files": "总文件数",
        "inventoried_lines": "纳入行数 (Inventoried Lines)",
        "dim_coverage": "\n## 各维度覆盖率 (Multi-Dimensional Coverage)\n",
        "col_dimension": "维度",
        "col_covered": "覆盖行数",
        "dim_legend": "维度语义",
        "col_pct": "覆盖比例",
        "trail_title": "# 审计轨迹记录 (Audit Trail)",
        "total_events": "总事件数",
        "timeline": "\n## 1. 状态事件时间线 (Event Timeline)\n",
        "col_rev": "Rev",
        "col_time": "时间",
        "col_actor": "Actor",
        "col_event": "事件类型",
        "provenance": "\n## 2. 发现溯源映射 (Finding Provenance)\n",
        "prov_hunt": "Hunt 任务",
        "prov_verify": "Verify 任务",
        "cost_title": "# 资源消耗与成本报告 (Cost & Telemetry Report)",
        "total_tasks": "总入队任务数 (Total Enqueued Tasks)",
        "total_tasks_executed": "总执行任务数 (Total Executed Tasks)",
        "executed_not_recorded": (
            "执行数未被调用方记录，此处暂显示入队总数"
        ),
        "retries": "重试次数 (Retries)",
        "tasks_per_kloc": "每千行任务数 (Tasks/kLOC)",
        "tasks_per_finding": "每确认发现任务数",
        "token_status": "Token 计量状态",
        "unavailable_reason": "不可用原因",
        "cache_section": "\n## 缓存与协议开销 (Cache & Protocol Overhead)\n",
        "cache_hits": "缓存命中 (Cache Hits)",
        "protocol_overhead": "协议开销任务数 (Protocol Overhead)",
        "m_protocol_overhead_ratio": "协议开销比 (SLO ≤ 15%)",
        "m_empty_receipt_bytes": "最大无发现回执体积 (字节, SLO ≤ 1024)",
        "non_computable": "不可计算 (non-computable)",
        "unavailable": "不可得 (unavailable)",
        "stage_breakdown": "\n## 阶段任务明细 (Stage Breakdown)\n",
        "metrics_six_ten": "\n## 设计指标 (SYSTEM_DESIGN §6.10)\n",
        "rejection_distribution": "驳回原因分布",
        "card_coverage": "知识卡片覆盖审计",
        "cards_catalog_active": "激活目录卡片数",
        "cards_cited_distinct": "已引用去重卡片数",
        "cards_zero_output": "零产出卡片数（未被引用）",
        "cards_zero_output_list": "零产出卡片 ID",
        "cards_uncataloged": "目录外引用卡片 ID",
        "cards_other_tag": "other:<tag> 引用次数",
        "retry_quarantine_loss": "重试 / 隔离损耗 (SDR21-038)",
        "m_loss_executed_tasks": "已执行任务数",
        "m_loss_retried_tasks": "重试任务数（>1 次尝试）",
        "m_loss_redo_tasks": "重做任务数（重试后完成）",
        "m_loss_quarantined_tasks": "隔离任务数",
        "m_redo_rate": "重做率（重试后完成 / 已执行，SLO ≤ 3%）",
        "m_hunt_share": "审读（hunt）占已执行任务比",
        "m_verify_per_candidate": "每候选验证任务数",
        "m_invalid_ratio": "无效任务比例（隔离+失败 / 已执行）",
        "m_usage_coverage": "带用量遥测的任务占比",
        "col_metric": "指标",
        "col_value": "值",
        "col_status": "状态",
        "col_stage": "阶段",
        "col_tasks": "任务数",
        "review_title": "# 本地 Skill 自审报告 (Skill Self-Review)",
        "total_anomalies": "检测到异常总数",
        "anomaly_list": "\n## 异常与改进清单 (Anomalies & Gaps)\n",
        "no_anomalies": "未发现显著流程或契约异常。",
        "impact": "影响",
        "recommendation": "建议",
        "unknown_note": "数据缺失说明",
        "local_dossier_note": "- 本地自审报告可引用运行卷宗；可移植 JSON 导出（`portable.json`）仅含白名单字段，每次 finalize 始终生成且默认锁闭禁止跨仓自动导出（`export_locked: true`）。",
        "dashboard_heading": "## 0. 审计总览面板 (State / Fidelity / Coverage / Urgency)",
        "fidelity_label": "解析保真度分布",
        "coverage_label": "多维覆盖总览",
        "urgency_label": "紧迫度分布",
        "salvaged_banner": "> **[警告] 本次结果来自损坏账本抢救恢复 (`salvaged_from_corrupt`)**：处于恢复态，严禁宣称 `complete`，未核实结论须人工复核。",
        "offloaded_note": "完整追踪正文超过内联限值，已外移至",
        "card_provenance": "溯源 (Provenance)",
        "card_provenance_none": "未记录",
        "card_moved_note": "主报告体积预算已用尽，完整发现卡片已外移至",
        "table_paged_note": "发现总表超出主报告字节预算，完整总表已分页至附件：",
    },
}


class ReportLanguage:
    """Resolved report language with explicit unknown-language fallback."""

    def __init__(self, requested: str) -> None:
        """Resolve the requested language; unknown falls back to zh (recorded).

        A BCP-47 tag whose primary subtag is a supported language (``zh-CN`` →
        ``zh``) resolves to that language directly: it is a normalization, not a
        fallback, so no fallback disclosure is emitted.

        Requirements: SWR-012(语言解析) / DSR-068(回退留痕)
        """
        self.requested = requested
        if requested in SUPPORTED_LANGUAGES:
            self.language = requested
            self.fallback_applied = False
            return
        primary = str(requested or "").split("-", 1)[0].split("_", 1)[0].lower()
        if primary != requested and primary in SUPPORTED_LANGUAGES:
            self.language = primary
            self.fallback_applied = False
            return
        # DSR-068: unknown language falls back to zh and must be recorded.
        self.language = FALLBACK_LANGUAGE
        self.fallback_applied = True
        _logger.warning(
            "Unknown report_language %r; falling back to %r", requested, FALLBACK_LANGUAGE
        )

    @property
    def fallback_note(self) -> str:
        """The report-header note disclosing the applied language fallback.

        Requirements: SWR-012(回退可见) / DSR-068(报告头披露)
        """
        if not self.fallback_applied:
            return ""
        return (
            f"- **Language note**: requested report_language `{self.requested}` is not "
            f"supported; fell back to `{FALLBACK_LANGUAGE}` (supported: "
            f"{', '.join(SUPPORTED_LANGUAGES)})."
        )

    def t(self, key: str) -> str:
        """Look up a label in the resolved language (fallback table second).

        Requirements: SWR-012(标签本地化) / DSR-068(用户语言)
        """
        table = LABELS[self.language]
        return table.get(key, LABELS[FALLBACK_LANGUAGE].get(key, key))

    def state(self, state: str) -> str:
        """Terminal-state copy; unmapped states render as unknown state.

        Requirements: SWR-012(终态文案) / DSR-068(状态跟随语言)
        """
        return STATE_LABELS[self.language].get(state, STATE_LABELS[self.language]["unknown"])
