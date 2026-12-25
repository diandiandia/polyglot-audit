"""S6 self-review statistics, SLO gap metrics, and usage aggregation helpers (`auditkit.app`).

Extracted from `AuditService` so cost/SLO accounting lives in one single-purpose
module rather than bloating the application facade.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from auditkit.knowledge.catalog import KnowledgeCatalog
from auditkit.reporting.cost import CostTracker

_UNTRUSTED_CODE_SPAN_RE = re.compile(r"<untrusted_code\b[^>]*>.*?</untrusted_code>", flags=re.S)


def _packet_protocol_bytes(packet_path: Path) -> Optional[int]:
    """Return packet bytes excluding `<untrusted_code>` target source spans (`SDR21-038`)."""
    try:
        raw = packet_path.read_bytes()
    except OSError:
        return None
    total = len(raw)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return total
    if not isinstance(doc, dict):
        return total
    prompt_text = doc.get("prompt_text")
    if not isinstance(prompt_text, str) or "<untrusted_code" not in prompt_text:
        return total
    code_bytes = sum(
        len(m.group(0).encode("utf-8")) for m in _UNTRUSTED_CODE_SPAN_RE.finditer(prompt_text)
    )
    return max(0, total - code_bytes)


def attempt_loss_stats(conn: Any, run_id: str, executed_states: Iterable[str]) -> Dict[str, int]:
    """Retry/quarantine loss accounting from the attempts table (`SDR21-038`)."""
    exec_set = set(executed_states)
    rows = conn.execute(
        "SELECT t.state AS state, count(*) AS n, count(a.attempt_id) AS att "
        "FROM tasks t LEFT JOIN attempts a ON a.task_id = t.task_id "
        "WHERE t.run_id = ? GROUP BY t.task_id, t.state",
        (run_id,),
    ).fetchall()
    executed = 0
    retried = 0
    redo = 0
    quarantined = 0
    failed_tasks = 0
    for r in rows:
        state = str(r["state"] or "")
        if state not in exec_set:
            continue
        executed += 1
        attempts = int(r["att"] or 0)
        if attempts >= 2:
            retried += 1
            if state == "done":
                redo += 1
        if state == "quarantined":
            quarantined += 1
        elif state == "failed":
            failed_tasks += 1
    return {
        "executed_tasks": executed,
        "retried_tasks": retried,
        "redo_tasks": redo,
        "quarantined_tasks": quarantined,
        "failed_tasks": failed_tasks,
    }


def collect_cited_cards(conn: Any, run_id: str, run_path: Any = None) -> Tuple[set, int]:
    """Collect distinct cited knowledge-card ids and `other:<tag>` counts.

    Canonical source is each task's on-disk ``result.json`` receipt (the full
    worker result carries ``cards_cited``). The ``attempts.receipt_json`` row
    is a lightweight COMMIT record that no longer carries the citation list --
    aggregating from it silently yields ``0/150`` even when workers cited
    cards on every submission (cross-run defect X-01, 2026-12-10). When
    ``run_path`` is provided the disk receipts win; rows whose result file is
    missing/unreadable fall back to the ledger receipt so nothing regresses
    for headless embedders without a dossier.
    """
    cited: set = set()
    other_tag = 0

    def _absorb(receipt: Any) -> None:
        nonlocal other_tag
        if not isinstance(receipt, dict):
            return
        for c in receipt.get("cards_cited") or []:
            if not isinstance(c, str) or not c.strip():
                continue
            cid = c.strip()
            if cid.startswith("other:"):
                other_tag += 1
            else:
                cited.add(cid)

    seen_task_ids: set = set()
    if run_path is not None:
        tasks_root = Path(run_path) / "tasks"
        if tasks_root.is_dir():
            for r in conn.execute(
                "SELECT task_id FROM tasks WHERE run_id = ?", (run_id,)
            ).fetchall():
                task_id = str(r["task_id"])
                result_path = tasks_root / task_id / "result.json"
                try:
                    receipt = json.loads(result_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue  # fall back to the ledger receipt below
                seen_task_ids.add(task_id)
                _absorb(receipt)

    for r in conn.execute(
        "SELECT a.task_id AS task_id, a.receipt_json AS rj FROM attempts a "
        "JOIN tasks t ON a.task_id = t.task_id "
        "WHERE t.run_id = ? AND a.receipt_json IS NOT NULL",
        (run_id,),
    ).fetchall():
        if str(r["task_id"]) in seen_task_ids:
            continue  # the disk result already spoke for this task
        try:
            receipt = json.loads(r["rj"])
        except (ValueError, TypeError):
            continue
        _absorb(receipt)
    return cited, other_tag


def apply_s6_slo_gap_metrics(conn: Any, run_path: Path, run_id: str, tracker: CostTracker) -> None:
    """Compute `protocol_overhead_ratio` and `empty_receipt_max_bytes` from ledger + disk (`SDR21-038`)."""
    rows = conn.execute(
        """
        SELECT a.attempt_id, a.task_id,
               MAX(u.input_tokens) AS in_t, MAX(u.output_tokens) AS out_t
        FROM attempts a
        JOIN usage_records u ON u.attempt_id = a.attempt_id
        JOIN tasks t ON t.task_id = a.task_id
        WHERE t.run_id = ?
          AND (u.input_tokens IS NOT NULL OR u.output_tokens IS NOT NULL)
        GROUP BY a.attempt_id
        """,
        (run_id,),
    ).fetchall()
    protocol_tokens = 0
    worker_tokens = 0
    counted = 0
    for r in rows:
        packet_path = Path(run_path) / "tasks" / str(r["task_id"]) / "packet.json"
        packet_bytes = _packet_protocol_bytes(packet_path)
        if packet_bytes is None:
            continue
        worker = int(r["in_t"] or 0) + int(r["out_t"] or 0)
        if worker <= 0:
            continue
        protocol_tokens += packet_bytes // 4
        worker_tokens += worker
        counted += 1
    if counted > 0 and worker_tokens > 0:
        # Do not clamp at 1.0: if fixed prompt headers exceed worker tokens, surface the true ratio.
        tracker.set_protocol_overhead_ratio(protocol_tokens / worker_tokens)
        # Same measurement feeds the absolute protocol-overhead metric so the
        # rendered value is never permanently unavailable when packets+usage
        # exist; bytes//4 stays an ESTIMATE (never labeled exact).
        tracker.set_protocol_overhead(protocol_tokens, source="estimated")
    else:
        tracker.protocol_overhead_ratio_reason = (
            "no attempts carried both a published packet and token usage"
        )

    receipt_rows = conn.execute(
        """
        SELECT t.task_id FROM attempts a JOIN tasks t ON t.task_id = a.task_id
        WHERE t.run_id = ?
        GROUP BY t.task_id
        """,
        (run_id,),
    ).fetchall()
    max_empty = None
    for r in receipt_rows:
        result_path = Path(run_path) / "tasks" / str(r["task_id"]) / "result.json"
        try:
            raw = result_path.read_bytes()
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        records = doc.get("records") if isinstance(doc, dict) else None
        if records == []:
            size = len(raw)
            max_empty = size if max_empty is None else max(max_empty, size)
    if max_empty is not None:
        tracker.set_empty_receipt_max_bytes(max_empty)
    else:
        tracker.empty_receipt_max_bytes_reason = (
            "no empty-receipt (no-findings) attempts in this run"
        )

    cache_hits_total = 0
    cache_hits_found = False
    cache_hits_all_exact = True
    for r in conn.execute("SELECT DISTINCT task_id FROM tasks WHERE run_id = ?", (run_id,)).fetchall():
        usage_path = Path(run_path) / "tasks" / str(r["task_id"]) / "usage.json"
        try:
            udoc = json.loads(usage_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if not isinstance(udoc, dict) or udoc.get("availability") == "unavailable":
            continue
        cr = udoc.get("cache_read_input_tokens")
        cc = udoc.get("cache_creation_input_tokens")
        has_cache_metric = False
        if isinstance(cr, (int, float)) and not isinstance(cr, bool) and cr >= 0:
            cache_hits_total += int(cr)
            has_cache_metric = True
        if isinstance(cc, (int, float)) and not isinstance(cc, bool) and cc >= 0:
            # Record cache creation separately as telemetry presence without inflating cache hits.
            has_cache_metric = True
        if has_cache_metric:
            cache_hits_found = True
            if udoc.get("availability") != "exact":
                cache_hits_all_exact = False
    if cache_hits_found:
        tracker.set_cache_hits(cache_hits_total, source="exact" if cache_hits_all_exact else "estimated")


def apply_usage_records(conn: Any, run_id: str, tracker: CostTracker) -> None:
    """Aggregate persisted `usage_records` and ledger retry counts into `CostTracker`."""
    rows = conn.execute(
        """
        SELECT dimension, availability, value, unit, source
        FROM usage_records WHERE run_id = ?
        """,
        (run_id,),
    ).fetchall()

    token_rows = [
        r for r in rows
        if r["dimension"] in ("tokens", "total_tokens")
        and r["availability"] in ("exact", "estimated")
        and r["value"] is not None
    ]
    if token_rows:
        tracker.set_tokens(
            sum(int(r["value"]) for r in token_rows),
            source="exact" if all(r["availability"] == "exact" for r in token_rows) else "estimated",
        )
    elif rows:
        tracker.unavailable_reason = (
            "usage records were persisted but none carried a token-dimension value"
        )
    else:
        tracker.unavailable_reason = "no usage records were persisted for this run"

    retry_rows = conn.execute(
        """
        SELECT count(*) - 1 AS extra_attempts
        FROM attempts a
        JOIN tasks t ON a.task_id = t.task_id
        WHERE t.run_id = ?
        GROUP BY a.task_id
        HAVING count(*) > 1
        """,
        (run_id,),
    ).fetchall()
    retries = sum(r["extra_attempts"] for r in retry_rows)
    if retries:
        tracker.set_retries(int(retries), source="ledger")


def build_run_stats(
    skill_dir: Path,
    conn: Any,
    run_id: str,
    events: List[Dict[str, Any]],
    plan_dict: Dict[str, Any],
    manifest_dict: Dict[str, Any],
    coverage_summary: Dict[str, Any],
    cost_metrics: Dict[str, Any],
    all_findings: List[Dict[str, Any]],
    *,
    empty_receipt_bytes: Optional[List[int]] = None,
    collect_final_candidates_fn: Callable[[Any, str], List[Dict[str, Any]]],
    report_stage_tasks: int,
    fixed_prompt_token_estimate: int,
    error_event_types: Iterable[str],
    recon_guard_event: str,
    coverage_accounting_event_types: Iterable[str],
    run_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Assemble S6 self-review inputs from real ledger/plan/finding projections."""
    stage_tasks: Dict[str, int] = {}
    total_tasks = 0
    for r in conn.execute(
        "SELECT kind, count(*) AS cnt FROM tasks WHERE run_id = ? GROUP BY kind",
        (run_id,),
    ).fetchall():
        stage_tasks[r["kind"]] = r["cnt"]
        total_tasks += r["cnt"]
    stage_tasks["report"] = report_stage_tasks
    total_tasks += report_stage_tasks

    verdict_distribution: Dict[str, int] = {}
    for f in all_findings:
        v = f.get("verdict", "unknown")
        verdict_distribution[v] = verdict_distribution.get(v, 0) + 1

    knowledge_gaps = [
        e["payload"]
        for e in events
        if e["event_type"] == "analysis_gap_recorded"
        and isinstance(e.get("payload"), dict)
        and (
            e["payload"].get("source") == "knowledge"
            or e["payload"].get("gap_kind") == "knowledge_gap"
        )
    ]

    detected_languages = sorted({
        f.get("language", "unknown")
        for f in manifest_dict.get("files", [])
        if f.get("language")
    })
    catalog = KnowledgeCatalog(Path(skill_dir) / "knowledge")
    uncovered_languages = [
        lang for lang in detected_languages
        if lang != "unknown" and not catalog.get_language_index(lang)
    ]
    cited_cards, cited_other_tag = collect_cited_cards(conn, run_id, run_path=run_path)
    card_inputs = {
        "card_catalog_ids": catalog.active_card_ids(),
        "cited_card_ids": sorted(cited_cards),
        "cited_other_tag_count": cited_other_tag,
    }

    usage_missing_rows = conn.execute(
        """
        SELECT count(DISTINCT a.attempt_id) AS cnt
        FROM attempts a
        JOIN tasks t ON a.task_id = t.task_id
        WHERE t.run_id = ?
          AND a.status != 'expired'
          AND NOT EXISTS (
              SELECT 1 FROM usage_records u
              WHERE u.attempt_id = a.attempt_id
                AND u.availability IN ('exact', 'estimated')
          )
        """,
        (run_id,),
    ).fetchone()["cnt"]

    err_types = set(error_event_types)
    cov_types = set(coverage_accounting_event_types)
    error_events = sum(1 for e in events if e["event_type"] in err_types)
    coverage_unreported = sum(
        1 for e in events
        if e["event_type"] == "analysis_gap_recorded"
        and (e.get("payload") or {}).get("gap_kind") == "coverage_unreported"
    )
    guard_baseline_reported = sum(
        1 for e in events if e["event_type"] == recon_guard_event
    )
    triage_recorded = 1 if plan_dict.get("units") else 0

    hunt_done = conn.execute(
        "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND kind = 'hunt' AND state = 'done'",
        (run_id,),
    ).fetchone()["cnt"]
    candidate_count = len(collect_final_candidates_fn(conn, run_id))
    observed_rate = round(candidate_count / hunt_done, 4) if hunt_done else None
    # v2.1 budgets are coverage-driven (DA-10): no per-unit candidate estimate
    # is configured anywhere, and runtime calibrate_backpressure absorbs drift.
    # A fabricated 0.2 yardstick produced phantom "deviation 3275%" anomalies
    # in two consecutive live runs (observed 3.72 / 6.75) -- report None so the
    # deviation anomaly only fires when a real configured estimate exists.
    calibration = {
        "configured_candidate_rate_estimate": None,
        "observed_candidates_per_hunt_unit": observed_rate,
        "hunt_units_executed": hunt_done,
        "candidates": candidate_count,
    }

    return {
        "total_tasks": total_tasks,
        "stage_tasks": stage_tasks,
        "coverage_summary": dict(
            coverage_summary,
            coverage_gaps=[
                e["payload"] for e in events
                if e["event_type"] in cov_types
            ],
        ),
        "cost_metrics": cost_metrics,
        "verdict_distribution": verdict_distribution,
        "knowledge_gaps": knowledge_gaps,
        "knowledge_version": conn.execute(
            "SELECT knowledge_version FROM runs WHERE run_id = ?", (run_id,)
        ).fetchone()["knowledge_version"],
        "detected_languages": detected_languages,
        "uncovered_languages": uncovered_languages,
        "error_events": error_events,
        "usage_missing_count": int(usage_missing_rows),
        "coverage_unreported_count": coverage_unreported,
        "guard_baseline_reported": guard_baseline_reported,
        "guard_triage_consumed": triage_recorded,
        "budget_coverage_forecast": plan_dict.get("budget_coverage_forecast"),
        "calibration": calibration,
        "plan_hunt_units": plan_dict.get("hunt_units"),
        "total_inventoried_files": len(manifest_dict.get("files", [])),
        "card_catalog_ids": card_inputs["card_catalog_ids"],
        "cited_card_ids": card_inputs["cited_card_ids"],
        "cited_other_tag_count": card_inputs["cited_other_tag_count"],
        "empty_receipt_bytes": list(empty_receipt_bytes or []),
        "protocol_overhead_inputs": {
            "fixed_prompt_tokens": fixed_prompt_token_estimate,
            "executed_tasks": int(total_tasks),
        },
    }


def build_lessons_markdown(
    skill_dir: Path,
    conn: Any,
    run_id: str,
    manifest_dict: Dict[str, Any],
    plan_dict: Dict[str, Any],
    run_stats: Dict[str, Any],
    findings: List[Dict[str, Any]],
    *,
    snapshot_id: str = "",
    utc_now_iso_str: str = "",
    provisional_state: str = "",
) -> str:
    """Render a clean, self-contained `report/lessons.md` populated from SelfReview + ledger diagnostics."""
    from auditkit.reporting.self_review import SelfReview

    try:
        lessons_template = (Path(skill_dir) / "references" / "lessons-template.md").read_text(encoding="utf-8")
    except OSError:
        lessons_template = "# Skill 问题 Lesson 模板（运行产物标准形态）\n\n## 一、运行元信息\n\n## 二、自动自审结论（SKILL-REVIEW 摘要）\n\n## 四、开放问题（O-xx）\n"

    done_units = int(
        conn.execute(
            "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND state = 'done'",
            (run_id,),
        ).fetchone()["cnt"]
    )
    ver_row = conn.execute("SELECT skill_version FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    skill_ver_str = (ver_row[0] if ver_row else None) or "?"
    c_cnt = sum(1 for f in findings if f.get("verdict") == "confirmed")
    nv_cnt = sum(1 for f in findings if f.get("verdict") == "needs_validation")
    uv_cnt = sum(1 for f in findings if f.get("verdict") == "unverified")

    meta_table = "\n".join([
        "| 项 | 值 |",
        "|---|---|",
        f"| `run_id` | `{run_id}` |",
        f"| 日期 / 快照 ID / skill 版本 | {utc_now_iso_str} / `{snapshot_id or manifest_dict.get('snapshot_id', '?')}` / {skill_ver_str} |",
        f"| 终态 / 发现汇总 | `{provisional_state or 'finalizing'}` (`confirmed={c_cnt}, needs_validation={nv_cnt}, unverified={uv_cnt}`) |",
        f"| 覆盖率（全阶段已完成任务 / 计划 Hunt 单元） | {done_units} / {plan_dict.get('hunt_units', '?')} |",
    ])
    empty_meta_block = (
        "| 项 | 值 |\n"
        "|---|---|\n"
        "| run_id / run 目录 | |\n"
        "| 目标项目 | （按授权记录；默认只记规模与语言分布，不记名称） |\n"
        "| 日期 / 快照 ID / skill 版本 | |\n"
        "| 覆盖率（已审单元 / 总单元） | |"
    )
    if empty_meta_block in lessons_template:
        lessons_out = lessons_template.replace(empty_meta_block, meta_table, 1)
    else:
        lessons_out = lessons_template.replace("## 一、运行元信息", "## 一、运行元信息\n\n" + meta_table, 1)

    anoms = SelfReview(run_stats).collect()
    if anoms:
        review_lines = []
        for a in anoms:
            cat = str(a.get("category") or "anomaly")
            ev_txt = str(a.get("evidence") or a.get("summary") or a.get("detail") or "").strip()
            imp_txt = str(a.get("impact") or "").strip()
            rec_txt = str(a.get("recommendation") or "").strip()
            parts = [p for p in (ev_txt, f"影响: {imp_txt}" if imp_txt else "", f"建议: {rec_txt}" if rec_txt else "") if p]
            review_lines.append(f"- **[{cat}]** {'；'.join(parts)}")
        review_block = "\n".join(review_lines)
    else:
        review_block = "- 本次运行 8 类自审检测均未检出异常。"

    # Add telemetry digest line under section 2
    cost_m = run_stats.get("cost_metrics") or {}
    cited_n = len(run_stats.get("cited_card_ids") or [])
    cat_n = len(run_stats.get("card_catalog_ids") or [])
    tok_tot = cost_m.get("total_tokens")
    tok_disp = str(tok_tot) if tok_tot is not None else f"null ({cost_m.get('unavailable_reason') or 'unavailable'})"
    review_block += f"\n- **[telemetry]** `total_tokens={tok_disp}` | `cards_cited={cited_n}/{cat_n}`"
    lessons_out = lessons_out.replace(
        "## 二、自动自审结论（SKILL-REVIEW 摘要）",
        "## 二、自动自审结论（SKILL-REVIEW 摘要）\n\n" + review_block,
        1,
    )

    # Synthesize runtime diagnostic rows (`AUTO-xx`) under section 4
    diag_rows: List[str] = []
    rej_rows = conn.execute(
        "SELECT count(*) AS cnt FROM events WHERE run_id = ? AND event_type = 'attempt_failed'",
        (run_id,),
    ).fetchone()
    rej_cnt = int(rej_rows["cnt"]) if rej_rows else 0
    if rej_cnt > 0:
        diag_rows.append(
            f"| AUTO-01 | `events.db attempt_failed` ({rej_cnt} 次) | 部分提交被校验拒收或任务失败重排 | 检查对应 `tasks/<id>/validation.json` 规则提示并校准 worker 输出契约 | 自动记录 |"
        )
    exp_cnt = int(
        conn.execute(
            "SELECT count(*) AS cnt FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
            "WHERE t.run_id = ? AND a.status IN ('expired', 'superseded')",
            (run_id,),
        ).fetchone()["cnt"]
    )
    if exp_cnt > 0:
        diag_rows.append(
            f"| AUTO-02 | `attempts expired/superseded` ({exp_cnt} 次) | 分析任务超时或重派产生了失效租约 | 增大单批超时/缩短单包规模或减少 `--batch` 并发 | 自动记录 |"
        )
    gap_rows = conn.execute(
        "SELECT gap_kind, count(*) AS cnt FROM analysis_gaps WHERE run_id = ? GROUP BY gap_kind ORDER BY cnt DESC LIMIT 5",
        (run_id,),
    ).fetchall()
    if gap_rows:
        summary_g = ", ".join(f"{r['gap_kind']}×{r['cnt']}" for r in gap_rows)
        diag_rows.append(
            f"| AUTO-03 | `analysis_gaps` ({summary_g}) | 存在未闭合的分析缺口（如例外区间或同模型第二意见） | 按缺口类型补齐覆盖或切换异构模型复核 | 自动记录 |"
        )
    if cat_n > 0 and cited_n == 0:
        diag_rows.append(
            f"| AUTO-04 | `cards_cited = 0 / {cat_n}` | 知识卡未在顶层 `cards_cited` 字段中被 worker 引用 | 在 packet 显式注入卡索引并要求顶层返回 `cards_cited` | 自动记录 |"
        )
    if diag_rows:
        sec4_header = "| # | 证据（file:line / 事件） | 影响 | 建议修复方向（必须为通用机制） | 状态 |\n|---|---|---|---|---|"
        if sec4_header in lessons_out:
            lessons_out = lessons_out.replace(
                sec4_header,
                sec4_header + "\n" + "\n".join(diag_rows),
                1,
            )
    return lessons_out
