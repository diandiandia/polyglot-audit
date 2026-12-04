"""S6 self-review statistics, SLO gap metrics, and usage aggregation helpers (`auditkit.app`).

Extracted from `AuditService` so cost/SLO accounting lives in one single-purpose
module rather than bloating the application facade.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from auditkit.knowledge.catalog import KnowledgeCatalog
from auditkit.reporting.cost import CostTracker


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


def collect_cited_cards(conn: Any, run_id: str) -> Tuple[set, int]:
    """Collect distinct cited knowledge-card ids and `other:<tag>` counts from receipts."""
    cited: set = set()
    other_tag = 0
    for r in conn.execute(
        "SELECT a.receipt_json AS rj FROM attempts a "
        "JOIN tasks t ON a.task_id = t.task_id "
        "WHERE t.run_id = ? AND a.receipt_json IS NOT NULL",
        (run_id,),
    ).fetchall():
        try:
            receipt = json.loads(r["rj"])
        except (ValueError, TypeError):
            continue
        if not isinstance(receipt, dict):
            continue
        for c in receipt.get("cards_cited") or []:
            if not isinstance(c, str) or not c.strip():
                continue
            cid = c.strip()
            if cid.startswith("other:"):
                other_tag += 1
            else:
                cited.add(cid)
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
        try:
            packet_bytes = packet_path.stat().st_size
        except OSError:
            continue
        worker = int(r["in_t"] or 0) + int(r["out_t"] or 0)
        if worker <= 0:
            continue
        protocol_tokens += packet_bytes // 4
        worker_tokens += worker
        counted += 1
    if counted > 0 and worker_tokens > 0:
        tracker.set_protocol_overhead_ratio(min(1.0, protocol_tokens / worker_tokens))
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
        if r["dimension"] == "tokens" and r["availability"] in ("exact", "estimated")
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
    cited_cards, cited_other_tag = collect_cited_cards(conn, run_id)
    card_inputs = {
        "card_catalog_ids": catalog.active_card_ids(),
        "cited_card_ids": sorted(cited_cards),
        "cited_other_tag_count": cited_other_tag,
    }

    usage_missing_rows = conn.execute(
        """
        SELECT count(*) AS cnt
        FROM attempts a
        JOIN tasks t ON a.task_id = t.task_id
        LEFT JOIN usage_records u ON u.attempt_id = a.attempt_id
        WHERE t.run_id = ? AND (u.attempt_id IS NULL OR u.availability = 'unavailable')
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
    calibration = {
        "configured_candidate_rate_estimate": 0.2,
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
