"""Extracted `finalize()` orchestration flow (`auditkit.app`).

Pure refactor from `service.py` (no behavior or signature changes).
Called by `AuditService.finalize(...)` as a thin facade delegation.
Zero third-party dependencies; never imports `sqlite3` or `service.py`.
"""

from __future__ import annotations

import contextlib
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from auditkit.analysis.dedup import build_fingerprint_record, compute_fingerprint
from auditkit.analysis.rating import RatingEngine
from auditkit.analysis.verifier import Verifier
from auditkit.app import dossier_ops, pipeline_ops, s6_metrics
from auditkit.contracts.errors import (
    CorruptRunError,
    InvalidInputError,
    LedgerCorruptError,
    SnapshotDriftError,
    StateError,
    StorageError,
)
from auditkit.contracts.gates import GateEngine, classify_overflow_payload
from auditkit.contracts.schema_validator import SchemaValidator, load_schema
from auditkit.contracts.semantic_validator import (
    SemanticValidator,
    calculate_validation_priority,
)
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import (
    BUCKET_1_HUNT,
    BUCKET_2_VERIFY,
    BUCKET_3_ESCALATE,
    BudgetLedger,
)
from auditkit.ledger.event_store import EventStore, utc_now_iso
from auditkit.ledger.locks import RunLock
from auditkit.ledger.task_queue import sha256_text
from auditkit.reporting.cost import CostTracker
from auditkit.reporting.coverage import CoverageCalculator
from auditkit.reporting.secret_masker import SecretMasker, mask_secrets

SECOND_OPINION_TASK_KEY_PREFIX = "verify:second-opinion:"
DISPATCHED_TASK_STATES = ("claimed", "running", "done", "failed", "quarantined")
EXECUTED_TASK_STATES = ("done", "failed", "quarantined")
REPORT_STAGE_TASKS = 1
FINDINGS_ARTIFACT_KIND = "verified_findings"
CANDIDATE_POOL_ARTIFACT_KIND = "candidate_pool"
FINDING_RECORD_ARTIFACT_KIND = "finding_record"
FINDING_HISTORY_ARTIFACT_KIND = "finding_history"
FINDING_ADJUDICATED_EVENT = "finding_adjudicated"
FINDING_TRANSITION_EVENT_TYPES = ("finding_adjudicated",)
UNPROCESSED_UNITS_REASON = "unprocessed_units"
UNVERIFIED_SYNTHETIC_REASON = "verification_not_completed_before_finalize"
_normalize_trace_steps = pipeline_ops.normalize_trace_steps


def run_finalize(
    svc,
    run_id: str,
    run_dir: Optional[str | Path] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    reason: Optional[str] = None,
    *,
    adjudicate: Optional[Any] = None,
    report_generator_cls: Optional[Any] = None,
) -> Dict[str, Any]:
    if report_generator_cls is not None:
        ReportGenerator = report_generator_cls  # noqa: N806 - preserves monkeypatch seam
    else:
        from auditkit.reporting.generator import ReportGenerator  # noqa: N806
    """Finalize run under `short` lock: G1/G2 -> staged B1/B2 reports -> G3/G4 -> atomic commit (`SD §5.3`)."""
    if run_dir is None:
        raise InvalidInputError("run_dir is required for finalize")
    run_path = Path(run_dir)
    svc._require_events_db(run_path)

    with RunLock(run_path, lock_kind="short", command="finalize"):
        with contextlib.closing(svc._open_run_db(run_path)) as conn:
            eff_run_id = svc._resolve_run_id(conn, run_path, run_id or None)
            art_mgr = ArtifactManager(run_path, conn)
            store = EventStore(conn)

            run_row = conn.execute(
                "SELECT state, report_generation_id, salvaged_from_corrupt, skill_version, knowledge_version, revision FROM runs WHERE run_id = ?",
                (eff_run_id,),
            ).fetchone()
            cur_state = str(run_row["state"])
            next_report_gen_num = int(run_row["report_generation_id"] or 0) + 1
            salvaged_flag = bool(run_row["salvaged_from_corrupt"]) or (cur_state == "salvaged_from_corrupt")
            run_knowledge_ver = str(run_row["knowledge_version"] or "2.1.0")

            if cur_state == "corrupt":
                raise StateError(
                    f"Run {eff_run_id} is in state 'corrupt'; run `audit resume --salvage` before finalize"
                )
            if adjudicate is not None:
                if cur_state not in ("complete", "incomplete"):
                    raise StateError(
                        f"--adjudicate requires terminal state 'complete' or 'incomplete', got '{cur_state}'"
                    )
                # Validate-before-transition: integrity is checked first (drift still
                # routes adjudicating -> finalizing -> corrupt), then the whole payload is
                # parsed and every adjudicated finding is built and semantically validated
                # in memory. Only a fully valid payload enters `adjudicating`, so a bad
                # payload leaves the run in its terminal state and can simply be retried.
                try:
                    svc._check_finalize_integrity(art_mgr, eff_run_id, run_path)
                except (LedgerCorruptError, SnapshotDriftError):
                    store.transition_state(eff_run_id, "adjudicating", reason="external_adjudication")
                    store.transition_state(eff_run_id, "finalizing", reason="corrupt_detected_pre_adjudication")
                    store.transition_state(
                        eff_run_id, "corrupt", reason="artifact/snapshot verification failed during finalize"
                    )
                    raise

                try:
                    raw_adj = (
                        json.loads(Path(adjudicate).read_text(encoding="utf-8"))
                        if isinstance(adjudicate, (str, Path)) and Path(str(adjudicate)).is_file()
                        else adjudicate
                    )
                except (OSError, ValueError) as exc:
                    raise InvalidInputError(f"--adjudicate payload is not readable JSON: {exc}") from exc
                if isinstance(raw_adj, list):
                    adj_items = [x for x in raw_adj if isinstance(x, dict)]
                elif isinstance(raw_adj, dict):
                    adj_items = (
                        [x for x in (raw_adj.get("adjudications") or raw_adj.get("items") or []) if isinstance(x, dict)]
                        if ("adjudications" in raw_adj or "items" in raw_adj)
                        else ([raw_adj] if raw_adj else [])
                    )
                else:
                    adj_items = []
                if not adj_items:
                    raise InvalidInputError("--adjudicate payload must contain at least one adjudication entry")

                manifest_for_adj = json.loads((run_path / "snapshot" / "manifest.json").read_text(encoding="utf-8"))
                existing_findings = svc._load_run_findings(run_path)
                sem_adj = SemanticValidator(
                    manifest=manifest_for_adj,
                    current_run_id=eff_run_id,
                    snapshot_root=run_path / "snapshot",
                )

                prepared_adj: List[Tuple[str, str, Dict[str, Any], str]] = []
                for adj_obj in adj_items:
                    target_fid = str(adj_obj.get("finding_id") or "").strip()
                    target_verdict = str(adj_obj.get("verdict") or "confirmed").strip()
                    if not target_fid or target_fid not in existing_findings:
                        raise InvalidInputError(f"--adjudicate target finding_id '{target_fid}' not found in run findings")
                    if target_verdict not in ("confirmed", "rejected", "needs_validation", "unverified"):
                        raise InvalidInputError(f"--adjudicate invalid verdict '{target_verdict}'")

                    updated = json.loads(json.dumps(existing_findings[target_fid], ensure_ascii=False))
                    prev_level = str(updated.get("evidence_level") or "E1")
                    if prev_level != "E1":
                        raise InvalidInputError(
                            f"--adjudicate only supplements E1 findings; '{target_fid}' is already {prev_level}"
                        )
                    adj_att_id = f"att-adj-{uuid.uuid4().hex[:8]}"
                    ext_facts = str(adj_obj.get("external_facts") or adj_obj.get("reason") or "external adjudication").strip()

                    if target_verdict == "confirmed":
                        new_level = "E2"
                        updated.pop("blockers", None)
                        updated.pop("validation_plan", None)
                        if adj_obj.get("remediation"):
                            updated["remediation"] = adj_obj["remediation"]
                        elif not updated.get("remediation"):
                            updated["remediation"] = {"change": ext_facts, "regression_test": "Verify adjudicated protection"}
                        if isinstance(adj_obj.get("steps"), list) and adj_obj["steps"]:
                            updated["steps"] = adj_obj["steps"]
                        if isinstance(adj_obj.get("languages"), list) and adj_obj["languages"]:
                            updated["languages"] = adj_obj["languages"]
                        if adj_obj.get("title"):
                            updated["title"] = str(adj_obj["title"])
                        if adj_obj.get("issue"):
                            updated["issue"] = str(adj_obj["issue"])
                        if adj_obj.get("second_opinion"):
                            updated["second_opinion"] = adj_obj["second_opinion"]
                        raw_rating = adj_obj.get("rating") if isinstance(adj_obj.get("rating"), dict) else dict(updated.get("rating") or {})
                        impact = int(raw_rating.get("impact") or 3)
                        exploit = int(raw_rating.get("exploitability") or 3)
                        reasons = raw_rating.get("factor_reasons") if isinstance(raw_rating.get("factor_reasons"), dict) else {}
                        impact_why = str(reasons.get("impact_why") or raw_rating.get("impact_why") or ext_facts).strip()
                        exploit_why = str(reasons.get("exploitability_why") or raw_rating.get("exploitability_why") or ext_facts).strip()
                        updated["rating"] = RatingEngine.compute_rating(
                            impact,
                            exploit,
                            impact_why,
                            exploit_why,
                            adjustment=raw_rating.get("adjustment"),
                        )
                    elif target_verdict == "rejected":
                        new_level = str(adj_obj.get("evidence_level") or "E2")
                        if new_level not in ("E1", "E2"):
                            new_level = "E2"
                        ce = adj_obj.get("counter_evidence") if isinstance(adj_obj.get("counter_evidence"), dict) else dict(updated.get("counter_evidence") or {})
                        if not ce.get("rationale") and not ce.get("reason"):
                            ce["rationale"] = ext_facts
                        if not ce.get("anchors"):
                            src = updated.get("source") or {}
                            snk = updated.get("sink") or {}
                            fallback_anc = []
                            for ep in (snk, src):
                                if isinstance(ep, dict) and ep.get("path") and ep.get("line"):
                                    fallback_anc.append({
                                        "path": str(ep["path"]),
                                        "line_start": int(ep["line"]),
                                        "line_end": int(ep["line"]),
                                        "symbol": str(ep.get("symbol") or ""),
                                    })
                                    break
                            ce["anchors"] = fallback_anc
                        ce["anchors"] = svc._normalize_counter_evidence_anchors(run_path, ce.get("anchors"))
                        updated["counter_evidence"] = ce
                    else:
                        new_level = "E1"

                    updated["verdict"] = target_verdict
                    updated["evidence_level"] = new_level
                    prov = updated.setdefault("provenance", {})
                    if not isinstance(prov, dict):
                        prov = {}
                        updated["provenance"] = prov
                    prov["verify_attempt_id"] = adj_att_id
                    vtasks = list(prov.get("verify_tasks") or [])
                    if f"adj:{adj_att_id}" not in vtasks:
                        vtasks.append(f"adj:{adj_att_id}")
                    prov["verify_tasks"] = vtasks
                    if prev_level != new_level and (prev_level, new_level) in (("E1", "E2"), ("E2", "E1"), ("E3", "E1")):
                        hist = list(updated.get("evidence_history") or [])
                        hist.append({
                            "from_level": prev_level,
                            "to_level": new_level,
                            "attempt_id": adj_att_id,
                            "reason": ext_facts,
                        })
                        updated["evidence_history"] = hist
                    sem_adj.validate_finding(updated)
                    prepared_adj.append((target_fid, target_verdict, updated, adj_att_id))

                store.transition_state(eff_run_id, "adjudicating", reason="external_adjudication")
                BudgetLedger(conn).allocate_adjudicate_pool(eff_run_id, len(prepared_adj))
                for target_fid, target_verdict, updated, adj_att_id in prepared_adj:
                    adj_rel = f"findings/adjudicated-{adj_att_id}.json"
                    art_mgr.publish_artifact(
                        eff_run_id,
                        FINDINGS_ARTIFACT_KIND,
                        adj_rel,
                        json.dumps([updated], sort_keys=True, ensure_ascii=False).encode("utf-8"),
                    )
                    try:
                        fp_digest = compute_fingerprint(updated)
                    except Exception:
                        fp_digest = sha256_text(target_fid)
                    store.append_event(
                        eff_run_id,
                        FINDING_ADJUDICATED_EVENT,
                        {
                            "finding_id": target_fid,
                            "verdict": target_verdict,
                            "evidence_level": updated["evidence_level"],
                            "fingerprint_digest": fp_digest,
                            "verify_attempt_id": adj_att_id,
                            "adjudication": True,
                        },
                    )
                store.transition_state(eff_run_id, "finalizing", reason="adjudication_complete")
            else:
                if cur_state == "complete":
                    raise StateError(f"Run {eff_run_id} already reached terminal state 'complete'")
                in_flight_claims = conn.execute(
                    """
                    SELECT count(*) AS cnt
                    FROM attempts a
                    JOIN tasks t ON a.task_id = t.task_id
                    WHERE t.run_id = ? AND a.status IN ('claimed', 'running')
                      AND (a.expires_at IS NULL OR a.expires_at = 'driver-no-lease' OR a.expires_at >= ?)
                    """,
                    (eff_run_id, utc_now_iso()),
                ).fetchone()["cnt"]
                if in_flight_claims:
                    raise StateError(
                        f"Run {eff_run_id} still holds {in_flight_claims} attempt(s) under a valid lease; "
                        "pause and drain/reclaim before finalize."
                    )
                store.transition_state(eff_run_id, "finalizing", reason=reason or "finalize_started")

            svc._verify_finalize_integrity(art_mgr, store, eff_run_id, run_path)

            run_id = eff_run_id

            # Load snapshot manifest and plan. The plan is read from its §10.1
            # location with a read-only fallback to the legacy flat plan.json, so
            # a pre-§10.1 dossier can still be finalized/read (DSR-072) without
            # any in-place migration.
            with open(run_path / "snapshot" / "manifest.json", "r", encoding="utf-8") as f:
                manifest_dict = json.load(f)
            plan_dict = svc._load_plan(run_path)

            # Merge caller-supplied findings with findings persisted by verify-task
            # submissions (ANA -> LED wiring). Verified findings are loaded first,
            # then second-opinion adjudications override them by finding_id (a
            # conflict demotes the stored finding to needs_validation). Caller
            # findings get the run_id stamp here, so every finding evaluated below
            # is bound to this run.
            merged_findings: Dict[str, Dict[str, Any]] = {}
            for f in findings or []:
                if isinstance(f, dict):
                    merged_findings[f.get("finding_id") or f"anon-{len(merged_findings)}"] = f
            for pattern in ("findings/verified-*.json", "findings/adjudicated-*.json"):
                for vf_path in sorted(run_path.glob(pattern)):
                    try:
                        with open(vf_path, "r", encoding="utf-8") as f:
                            stored = json.load(f)
                    except (OSError, ValueError) as e:
                        raise CorruptRunError(
                            f"Verified findings artifact unreadable: {vf_path.name}",
                            details={"detail": str(e)},
                        )
                    for f in stored if isinstance(stored, list) else []:
                        merged_findings[f.get("finding_id") or f"anon-{len(merged_findings)}"] = f
            # SR-011 at the merge point (reports derive from records): a stored
            # confirmed finding without rating factor reasons cannot be presented
            # as a rated confirmed finding in the report -- demote honestly to
            # needs_validation, preserving all verified evidence (RUN-LESSONS
            # real run-011: verified findings lacked rating factors).
            for f in merged_findings.values():
                # Bookkeeping fill (SR-011): evidence level follows the claim
                # strength of the verdict. Findings persisted by older
                # generations may lack the field; absent values are filled,
                # worker-supplied values are never overwritten (SR-025).
                if not f.get("evidence_level"):
                    f["evidence_level"] = "E2" if f.get("verdict") == "confirmed" else "E1"
                raw_steps = f.get("steps")
                if raw_steps and any(isinstance(s, str) for s in raw_steps):
                    # Older-dossier shape normalization: findings persisted by
                    # generations before the contract alignment carry the
                    # contract's literal string steps; normalize in-memory so
                    # gates and reports see the recorded trace in contract shape
                    # (the submitted artifacts keep the original text verbatim).
                    f["steps"] = _normalize_trace_steps(raw_steps)
                if f.get("verdict") != "confirmed":
                    continue
                rating = f.get("rating") or {}
                nested = rating.get("factor_reasons") if isinstance(rating.get("factor_reasons"), dict) else {}
                missing = [
                    k for k in ("impact_why", "exploitability_why")
                    if not str(nested.get(k) or rating.get(k) or "").strip()
                ]
                if missing:
                    prev_level = str(f.get("evidence_level") or "E2")
                    f["verdict"] = "needs_validation"
                    # Demotion linkage (SR-011): a demoted claim no longer runs
                    # at confirmed strength -- evidence level follows.
                    f["evidence_level"] = "E1"
                    r0 = f.get("rating")
                    if isinstance(r0, dict):
                        for k in ("calculated_urgency", "final_urgency", "factor_reasons", "adjustment"):
                            r0.pop(k, None)
                        if not r0.get("validation_priority"):
                            r0["validation_priority"] = calculate_validation_priority(
                                int(r0.get("impact") or 3), int(r0.get("exploitability") or 3)
                            )
                    hist = f.setdefault("evidence_history", [])
                    if isinstance(hist, list):
                        hist.append({
                            "from_level": prev_level if prev_level in ("E1", "E2", "E3") else "E2",
                            "to_level": "E1",
                            "attempt_id": "program",
                            "reason": "demoted from confirmed: missing rating factor reasons",
                        })
                    if "insufficient_evidence" not in f.setdefault("blockers", []):
                        f["blockers"].append("insufficient_evidence")
                    f["validation_plan"] = (
                        f"re-rate with impact/exploitability factor reasons ({', '.join(missing)}) and "
                        "re-submit through an independent verification attempt"
                    )
                    f["rating"] = Verifier._pending_rating(
                        int(rating.get("impact") or 3),
                        int(rating.get("exploitability") or 3),
                    )

            all_findings = list(merged_findings.values())

            # DSR-066: candidates whose verify task never completed before finalize
            # are surfaced as explicit unverified findings instead of silently
            # disappearing with the queued/failed verify work. Candidates that
            # already carry a verified/adjudicated result are not duplicated.
            verified_candidate_ids = {
                cid
                for f in all_findings
                for cid in (f.get("candidate_refs") or [])
                if isinstance(cid, str) and cid
            }
            for row in conn.execute(
                """
                SELECT task_id, state, spec_json FROM tasks
                WHERE run_id = ? AND kind = 'verify' AND state NOT IN ('done', 'quarantined')
                ORDER BY task_id
                """,
                (run_id,),
            ).fetchall():
                try:
                    spec = json.loads(row["spec_json"])
                except ValueError:
                    continue
                spec_input = spec.get("input") if isinstance(spec.get("input"), dict) else {}
                cand = spec_input.get("candidate")
                if not isinstance(cand, dict):
                    # Second-opinion tasks are accounted via second_opinion_pending.
                    continue
                cand_id = str(cand.get("candidate_id") or spec.get("candidate_id") or "")
                if not cand_id or cand_id in verified_candidate_ids:
                    continue
                verified_candidate_ids.add(cand_id)
                verify_task_id = str(spec.get("verify_task_id", ""))
                src_ep = cand.get("source") if isinstance(cand.get("source"), dict) else {}
                snk_ep = cand.get("sink") if isinstance(cand.get("sink"), dict) else {}
                synth_finding: Dict[str, Any] = {
                    "schema_version": "2.1",
                    "finding_id": f"F-UNVERIFIED-{cand_id}",
                    "candidate_refs": [cand_id],
                    "verdict": "unverified",
                    "evidence_level": "E1",
                    "unverified_reason": (
                        UNVERIFIED_SYNTHETIC_REASON
                        if row["state"] != "quarantined"
                        else "verification_task_quarantined_after_retries"
                    ),
                    "issue": cand.get("issue", "unknown"),
                    "source": {
                        "path": str(src_ep.get("path") or "unknown"),
                        "line": max(1, int(src_ep.get("line") or 1)),
                        "symbol": str(src_ep.get("symbol") or "unknown"),
                        "kind": str(src_ep.get("kind") or "unknown"),
                    },
                    "sink": {
                        "path": str(snk_ep.get("path") or "unknown"),
                        "line": max(1, int(snk_ep.get("line") or 1)),
                        "symbol": str(snk_ep.get("symbol") or "unknown"),
                        "kind": str(snk_ep.get("kind") or "unknown"),
                    },
                    "verify_task_id": verify_task_id,
                    "verify_task_state": row["state"],
                    "provenance": {
                        "candidates": [cand_id],
                        "hunt_tasks": list((cand.get("provenance") or {}).get("hunt_tasks", [])),
                        "verify_tasks": [verify_task_id] if verify_task_id else [],
                    },
                }
                synth_finding["fingerprint"] = build_fingerprint_record(synth_finding)
                all_findings.append(synth_finding)

            for f in all_findings:
                f.setdefault("run_id", run_id)

            # Calculate coverage — dual denominators (SWR21-023): plan-scoped
            # paths come from the persisted plan's deep-read units (T4
            # inventory-only files stay out of the plan denominator), and
            # worker `skipped_ranges` are subtracted from `context_supplied`
            # so unreviewed ranges never inflate conditional coverage.
            plan_scoped_paths: Optional[set] = None
            for u in (plan_dict.get("units") or []):
                if not isinstance(u, dict) or u.get("disposition") == "inventory_only":
                    continue
                for r in (u.get("ranges") or []):
                    p = str((r or {}).get("path") or "")
                    if p:
                        (plan_scoped_paths := plan_scoped_paths or set()).add(p)
            cov_calc = CoverageCalculator(
                manifest_dict.get("files", []), plan_scoped_paths=plan_scoped_paths
            )
            for row in conn.execute("SELECT path, dimension, start_line, end_line FROM coverage_intervals WHERE run_id = ?", (run_id,)).fetchall():
                cov_calc.record_interval(row["path"], row["dimension"], row["start_line"], row["end_line"])
            tasks_dir = run_path / "tasks"
            empty_receipt_bytes: List[int] = []
            if tasks_dir.is_dir():
                for res_file in sorted(tasks_dir.glob("*/result.json")):
                    try:
                        wr = json.loads(res_file.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    if not (wr.get("records") or []):
                        empty_receipt_bytes.append(res_file.stat().st_size)
                    for sr in (wr.get("skipped_ranges") or []):
                        if isinstance(sr, dict) and sr.get("path"):
                            cov_calc.record_excluded_interval(
                                str(sr["path"]), "context_supplied",
                                int(sr.get("line_start", 1)), int(sr.get("line_end", 1)),
                            )
            coverage_summary = cov_calc.get_summary()
            # Dimension semantics legend + hole list in COVERAGE.md
            # (`RUN-LESSONS sf-007`): percentages alone could not distinguish
            # "25% unread" from overlapping re-reads, and unmet ranges were
            # only recomputable by hand.
            coverage_summary["dimension_legend"] = {
                "inventoried": "files in the frozen snapshot (denominator)",
                "signal_scanned": "union of lines a risk-signal pass touched (may overlap)",
                "context_supplied": "union of lines supplied to worker packets",
                "observed_read": "union of lines workers read from the snapshot",
                "verified_anchor": "union of lines backed by verified finding/rejection anchors",
            }
            # Hole list for the COVERAGE.md section (populated below once
            # accounting events are collected; sf-007).
            coverage_summary["coverage_holes"] = []

            art_mgr.cleanup_orphaned_temps()

            store = EventStore(conn)
            events = store.get_events(run_id)
            current_rev = conn.execute("SELECT revision FROM runs WHERE run_id = ?", (run_id,)).fetchone()["revision"]

            # §10.1 dossier alignment (A2): BUILD the merged candidate pool
            # (candidates/final.json) and the per-finding record/history
            # payloads here, but do NOT publish them before the gates —
            # they join the B1/B2 staging and commit in the SAME single
            # ledger transaction, so a G3/G4 rejection leaves layer A
            # unpublished and no mixed generation can ever be visible.
            dossier_payloads = dossier_ops.build_dossier_payloads(
                art_mgr,
                run_id,
                all_findings,
                events,
                candidate_pool_kind=CANDIDATE_POOL_ARTIFACT_KIND,
                finding_record_kind=FINDING_RECORD_ARTIFACT_KIND,
                finding_history_kind=FINDING_HISTORY_ARTIFACT_KIND,
                transition_event_types=FINDING_TRANSITION_EVENT_TYPES,
            )

            # SR-020 / DSR-067: cost telemetry from real ledger data — stage task
            # counts, the executed report stage, usage_records aggregation and the
            # retry count derived from the attempts table.
            cost_tracker = CostTracker()
            for r in conn.execute("SELECT kind, count(*) as cnt FROM tasks WHERE run_id = ? GROUP BY kind", (run_id,)).fetchall():
                for _ in range(r["cnt"]):
                    cost_tracker.record_task(r["kind"])
            for _ in range(REPORT_STAGE_TASKS):
                cost_tracker.record_task("report")
            # O-03: the executed denominator comes from the ledger's processed
            # terminal states (settled done / quarantined / failed) — never from
            # the enqueued plan scope, which the two COST.md totals report
            # separately. The synthesized report stage is the one stage finalize
            # itself executes.
            executed_counts = {
                r["kind"]: r["cnt"]
                for r in conn.execute(
                    f"SELECT kind, count(*) AS cnt FROM tasks WHERE run_id = ? "
                    f"AND state IN ({','.join('?' * len(EXECUTED_TASK_STATES))}) GROUP BY kind",
                    (run_id, *EXECUTED_TASK_STATES),
                ).fetchall()
            }
            executed_counts["report"] = executed_counts.get("report", 0) + REPORT_STAGE_TASKS
            cost_tracker.set_executed_tasks(executed_counts)
            # G-2 (SYSTEM_DESIGN §6.10): metric inputs wired from the ledger.
            cost_tracker.set_candidate_count(
                len(svc._collect_final_candidates(conn, run_id))
            )
            _att_total = conn.execute(
                "SELECT count(*) AS cnt FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
                "WHERE t.run_id = ?",
                (run_id,),
            ).fetchone()["cnt"]
            _att_missing = conn.execute(
                "SELECT count(*) AS cnt FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
                "LEFT JOIN usage_records u ON u.attempt_id = a.attempt_id "
                "WHERE t.run_id = ? AND (u.attempt_id IS NULL OR u.availability = 'unavailable')",
                (run_id,),
            ).fetchone()["cnt"]
            # RUN-LESSONS M4 (2026-12-13): an EXPIRED lease never executed,
            # so it cannot consume tokens and must not depress the
            # telemetry-coverage ratio -- but a FAILED attempt DID reach the
            # host (its tokens are consumed and genuinely unmeasured), so it
            # stays in the denominator. Split the composition out and carry
            # it into the disclosure instead of one undifferentiated
            # "<100% measured" signal.
            _att_expired_no_usage = conn.execute(
                "SELECT count(*) AS cnt FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
                "LEFT JOIN usage_records u ON u.attempt_id = a.attempt_id "
                "WHERE t.run_id = ? AND a.status = 'expired' "
                "AND (u.attempt_id IS NULL OR u.availability = 'unavailable')",
                (run_id,),
            ).fetchone()["cnt"]
            _att_measurable_total = max(0, _att_total - _att_expired_no_usage)
            cost_tracker.set_usage_coverage(
                max(0, _att_measurable_total - _att_missing),
                _att_measurable_total,
                denominator_note=(
                    f"expired-pre-execution excluded: {_att_expired_no_usage}"
                    if _att_expired_no_usage
                    else None
                ),
            )
            # SDR21-038: retry/quarantine loss accounting from the ledger.
            cost_tracker.set_loss_stats(svc._attempt_loss_stats(conn, run_id))
            svc._apply_usage_records(conn, run_id, cost_tracker)
            svc._apply_s6_slo_gap_metrics(conn, run_path, run_id, cost_tracker)
            cost_metrics = cost_tracker.compute_metrics(
                coverage_summary.get("total_inventoried_lines", 0),
                len([f for f in all_findings if f.get("verdict") == "confirmed"]),
            )

            # --- Real gate inputs (SD §3.4 / §5.3) -------------------------------
            # G1: plan/report original unit inventory vs DB COMPLETED non-cont hunt
            # tasks, plus any unresolved overflow / skipped_ranges / unexamined gaps
            # and context_supplied interval reconciliation when context intervals exist.
            plan_units = plan_dict.get("hunt_units", len(plan_dict.get("units", [])))
            plan_dispatch_units = [
                u
                for u in (plan_dict.get("units") or [])
                if isinstance(u, dict) and u.get("disposition", "deep_audit") != "inventory_only"
            ]
            completed_unit_ids = {
                str(r["task_key"])[len("hunt:") :]
                for r in conn.execute(
                    "SELECT task_key FROM tasks "
                    "WHERE run_id = ? AND kind = 'hunt' AND state = 'done' AND task_key LIKE 'hunt:%'",
                    (run_id,),
                ).fetchall()
            }
            db_hunt_tasks = len(completed_unit_ids)
            ctx_intervals_by_path: Dict[str, List[Tuple[int, int]]] = {}
            for crow in conn.execute(
                "SELECT path, start_line, end_line FROM coverage_intervals "
                "WHERE run_id = ? AND dimension = 'context_supplied'",
                (run_id,),
            ).fetchall():
                ctx_intervals_by_path.setdefault(str(crow["path"]), []).append(
                    (int(crow["start_line"]), int(crow["end_line"]))
                )
            # A1: gap accounting runs on EVERY finalize. Zero recorded
            # intervals means every planned range is missing -- it is
            # never interpreted as "nothing to audit" (the previous
            # skip-when-empty guard let a projection-loss failure finalize
            # as complete with zero holes). Shares the single predicate
            # with `_enqueue_patch_hole_tasks` so both sites can never
            # disagree again. The RANGES are kept (not just unit ids) so
            # the terminal gap list in the finalize receipt, COVERAGE.md
            # and the REPORT.md first screen all carry the same diff
            # (2026-12-12 review: the event-derived hole list was blind to
            # this kind -- patch-holes saw 3 missing ranges while every
            # terminal gap surface showed an empty list).
            missing_ranges_by_unit: Dict[str, List[Dict[str, Any]]] = (
                svc._plan_unit_missing_ranges(plan_dispatch_units, ctx_intervals_by_path)
            )
            unmet_context_units: List[str] = sorted(missing_ranges_by_unit)
            # RUN-LESSONS D3b: G1-1's live condition — an incomplete
            # unit with queued work is actionable (fail); with the
            # queue fully drained its ranges live in the unmet book
            # and the unit incompleteness is an accounted residual.
            _drain_pending = conn.execute(
                "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? "
                "AND state IN ('pending', 'failed', 'queued')",
                (run_id,),
            ).fetchone()["cnt"]
            _drain_inflight = conn.execute(
                """
                SELECT count(*) AS cnt FROM attempts a
                JOIN tasks t ON a.task_id = t.task_id
                WHERE t.run_id = ? AND a.status IN ('claimed', 'running')
                  AND (a.expires_at IS NULL OR a.expires_at = 'driver-no-lease' OR a.expires_at >= ?)
                """,
                (run_id, utc_now_iso()),
            ).fetchone()["cnt"]
            queue_drained = _drain_pending == 0 and _drain_inflight == 0
            overflow_records = [
                e["payload"]
                for e in events
                if e["event_type"] == "analysis_gap_recorded"
                and isinstance(e.get("payload"), dict)
                and e["payload"].get("gap_kind") in ("hunter_overflow", "packet_overflow")
                and not e["payload"].get("resolved")
            ]
            unresolved_skipped = [
                e["payload"]
                for e in events
                if e["event_type"] == "analysis_gap_recorded"
                and isinstance(e.get("payload"), dict)
                and e["payload"].get("gap_kind") in ("skipped_ranges", "unresolved_skipped_ranges")
                and not e["payload"].get("resolved")
            ]
            unresolved_unexamined = [
                e["payload"]
                for e in events
                if e["event_type"] == "analysis_gap_recorded"
                and isinstance(e.get("payload"), dict)
                and e["payload"].get("gap_kind") == "unexamined_categories"
                and not e["payload"].get("resolved")
            ]
            # Taxonomy split (`RUN-LESSONS sf-004`): only uncovered-tail
            # overflow is a coverage hole; successful splits are followup
            # bookkeeping; unexamined_categories are declared cross-boundary
            # scope (disclosed, non-blocking). classify_overflow_payload
            # also upgrades legacy reason-only events correctly.
            overflow_holes = [
                o for o in overflow_records if classify_overflow_payload(o) == "uncovered_tail"
            ]
            overflow_bookkeeping = len(overflow_records) - len(overflow_holes)
            g1_ctx: Dict[str, Any] = {
                "overflow_records": overflow_records,
                "overflow_holes": overflow_holes,
                "overflow_bookkeeping": overflow_bookkeeping,
                "unresolved_skipped_ranges": unresolved_skipped,
                "unexamined_categories": unresolved_unexamined,
                # F9 compensating control: strong-signal (auth/crypto/
                # token/verif...) declarations stay completeness blockers;
                # the rest are declared scope, disclosed non-blocking.
                # Legacy payloads without strong_signal are re-judged by
                # their text so old runs inherit the control too.
                "unexamined_blockers": [
                    p for p in unresolved_unexamined
                    if p.get("strong_signal")
                    or svc._is_strong_signal_unexamined(str(p.get("reason") or ""))
                ],
                "declared_scope_categories": len(unresolved_unexamined),
                "unmet_context_units": unmet_context_units,
                "queue_drained": queue_drained,
                "revision": current_rev,
            }
            if plan_dispatch_units:
                g1_ctx["plan_units"] = plan_dispatch_units
                g1_ctx["completed_unit_ids"] = completed_unit_ids
            else:
                g1_ctx["total_units"] = plan_units
                g1_ctx["completed_units"] = db_hunt_tasks
            g1_res = GateEngine().evaluate(run_id, "G1", g1_ctx)

            # Plan-coverage invariant: planned hunt work with no attempt record at
            # all was never dispatched; recon/verify tasks that never reached done
            # (verify: or an explicit quarantine) mean the plan scope was not fully
            # processed. Either way the run cannot claim 'complete'.
            hunt_attempt_count = conn.execute(
                """
                SELECT count(*) AS cnt
                FROM attempts a JOIN tasks t ON a.task_id = t.task_id
                WHERE t.run_id = ? AND t.kind = 'hunt'
                """,
                (run_id,),
            ).fetchone()["cnt"]
            recon_unprocessed = conn.execute(
                "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND kind = 'recon' AND state != 'done'",
                (run_id,),
            ).fetchone()["cnt"]
            verify_unprocessed = conn.execute(
                """
                SELECT count(*) AS cnt FROM tasks
                WHERE run_id = ? AND kind = 'verify' AND state NOT IN ('done', 'quarantined')
                """,
                (run_id,),
            ).fetchone()["cnt"]

            # Verify-task completion accounting (ANA -> LED wiring).
            verify_rows = conn.execute(
                "SELECT state, count(*) AS cnt FROM tasks WHERE run_id = ? AND kind = 'verify' GROUP BY state",
                (run_id,),
            ).fetchall()
            verify_states = {r["state"]: r["cnt"] for r in verify_rows}
            verify_enqueued = sum(verify_states.values())
            verify_done = verify_states.get("done", 0)
            verify_stats = {
                "enqueued": verify_enqueued,
                "done": verify_done,
                "complete": bool(verify_enqueued) and verify_done == verify_enqueued,
            }

            # G2: verify conservation (or submitted vs dispatched when no verify
            # tasks exist) + finding semantic integrity + High/Critical second opinion.
            dispatched_count = conn.execute(
                f"SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND state IN ({','.join('?' * len(DISPATCHED_TASK_STATES))})",
                (run_id, *DISPATCHED_TASK_STATES),
            ).fetchone()["cnt"]
            done_count = conn.execute(
                "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND state = 'done'",
                (run_id,),
            ).fetchone()["cnt"]
            in_flight_count = conn.execute(
                """
                SELECT count(*) AS cnt
                FROM attempts a
                JOIN tasks t ON a.task_id = t.task_id
                WHERE t.run_id = ? AND a.status IN ('claimed', 'running')
                AND (a.expires_at IS NULL OR a.expires_at = 'driver-no-lease' OR a.expires_at >= ?)
                """,
                (run_id, utc_now_iso()),
            ).fetchone()["cnt"]
            g2_ctx: Dict[str, Any] = {
                "findings": all_findings,
                "revision": current_rev,
                "in_flight_tasks": in_flight_count,
                "require_second_opinion": True,
                "manifest": manifest_dict,
                "snapshot_root": str(run_path / "snapshot"),
                "run_dir": str(run_path),
                "prove_exists_fn": lambda ref: (
                    bool(ref)
                    and (
                        (run_path / str(ref)).is_file()
                        or (run_path / "prove" / f"{ref}.json").is_file()
                    )
                ),
            }
            if verify_enqueued > 0:
                g2_ctx.update({
                    "total_verify_tasks": verify_enqueued,
                    "verified_done": verify_done,
                    "quarantined_verify": verify_states.get("quarantined", 0),
                    "unverified_on_halt": verify_unprocessed,
                })
            else:
                g2_ctx.update({
                    "submitted_tasks": done_count,
                    "dispatched_tasks": dispatched_count,
                })
            g2_res = GateEngine().evaluate(run_id, "G2", g2_ctx)

            # G3 same-generation reconciliation population: the LEDGER's
            # finding projection (what the report renders -- verified +
            # adjudicated + DSR-066-surfaced unverified skeletons). The
            # former semantic-validation pass count made G3 structurally
            # fail on any run with DSR-066 candidates (skeleton findings
            # intentionally lack full anchors), forcing spurious
            # gate_failed:G3 incompleteness; semantic validation is G2's
            # per-finding concern, not the G3 count reconciliation.
            ledger_findings_count = len(all_findings)

            # DSR-061: second opinions that were required but never completed are
            # recorded explicitly — the run must not imply a double review that
            # did not happen (no budget / not dispatched / not submitted).
            second_opinion_pending: List[str] = []
            for r in conn.execute(
                """
                SELECT task_id, state, spec_json FROM tasks
                WHERE run_id = ? AND task_key LIKE ?
                """,
                (run_id, SECOND_OPINION_TASK_KEY_PREFIX + "%"),
            ).fetchall():
                if r["state"] == "done":
                    continue
                try:
                    target = json.loads(r["spec_json"]).get("target_finding_id", "")
                except ValueError:
                    target = ""
                second_opinion_pending.append(target)
            if second_opinion_pending:
                svc._record_gap(
                    store,
                    run_id,
                    "second_opinion_pending",
                    "second-opinion tasks were enqueued but not completed before finalize",
                    finding_ids=second_opinion_pending,
                )

            for _gate in (g1_res, g2_res):
                store.append_event(
                    run_id,
                    "gate_evaluated",
                    {
                        "gate_id": _gate.gate_id,
                        "status": _gate.status,
                        "revision": current_rev,
                        "reason": _gate.reason or f"{_gate.gate_id} evaluated",
                        "failed_checks": [
                            {"check_id": c.check_id, "message": c.message}
                            for c in getattr(_gate, "checks", [])
                            if getattr(c, "status", "") != "pass"
                        ],
                    },
                )

            # Provisional terminal state from G1..G2 and the stop sequence; G3/G4 are
            # evaluated below against the staged/published artifacts (§5.3).
            pre_gates_passed = (
                g1_res.status == "pass"
                and g2_res.status == "pass"
            )

            # Stop-sequence reconciliation: budget exhaustion, unverified candidates,
            # and salvaged_from_corrupt force an incomplete terminal state.
            incomplete_reasons: List[str] = []
            if not pre_gates_passed:
                failed_gates = [
                    g.gate_id
                    for g in (g1_res, g2_res)
                    if g.status != "pass"
                ]
                incomplete_reasons.append("gate_failed:" + ",".join(failed_gates))
            if salvaged_flag:
                incomplete_reasons.append("salvaged_from_corrupt")

            if (
                (plan_units > 0 and hunt_attempt_count == 0)
                or recon_unprocessed
                or verify_unprocessed
            ):
                incomplete_reasons.append(UNPROCESSED_UNITS_REASON)

            # RUN-LESSONS D3a (2026-12-13): budget exhaustion is a LIVE
            # condition -- queued work exists AND the bucket that would
            # fund it is empty. A historical `budget_exhausted` gap event
            # no longer forces the terminal state by itself: the control
            # -inbox top-up is the designed mid-run remediation, and a run
            # that drained its queue after topping up is not honestly
            # described as budget-exhausted (two real runs finalized
            # incomplete through exactly this paradox). The event stays in
            # the accounting trail (`coverage_gaps`).
            _queued_by_kind: Dict[str, int] = {}
            for _q in conn.execute(
                "SELECT kind, count(*) AS cnt FROM tasks WHERE run_id = ? "
                "AND state IN ('pending', 'failed', 'queued') GROUP BY kind",
                (run_id,),
            ).fetchall():
                _queued_by_kind[str(_q["kind"])] = int(_q["cnt"])
            has_budget_exhausted = False
            if _queued_by_kind:
                b1_rem = BudgetLedger(conn).get_remaining(run_id, BUCKET_1_HUNT)
                b2_rem = BudgetLedger(conn).get_remaining(run_id, BUCKET_2_VERIFY)
                b3_rem = BudgetLedger(conn).get_remaining(run_id, BUCKET_3_ESCALATE)
                _hunt_queued = sum(n for k, n in _queued_by_kind.items() if k in ("hunt", "recon"))
                _verify_queued = sum(n for k, n in _queued_by_kind.items() if k == "verify")
                if (_hunt_queued > 0 and b1_rem <= 0) or (
                    _verify_queued > 0 and b2_rem <= 0 and b3_rem <= 0
                ):
                    has_budget_exhausted = True
            if has_budget_exhausted:
                incomplete_reasons.append("budget_exhausted")

            unverified = []
            for f in all_findings:
                if f.get("verdict") in ("needs_validation", "unverified"):
                    unverified.append({
                        "finding_id": f.get("finding_id"),
                        "verdict": f.get("verdict"),
                        "reason": f.get("unverified_reason") or "; ".join(f.get("blockers", [])) or None,
                    })

            # RUN-LESSONS D3b: `coverage_gap` events (task quarantines,
            # collector disclosures) are accounting-trail entries whose
            # range truth lives in the single-predicate unmet book —
            # G1-2 already blocks while that book is non-empty. The
            # event list stays in `coverage_gaps` (trail) and in
            # `complete_residual` disclosure on complete; it no longer
            # duplicates the actionable book as an incomplete reason.
            # `termination_uncertain_budget_retained` keeps its own
            # dedicated blocking reason below (unknown execution state
            # must never finalize complete).
            budget_retained_events = [
                e for e in events
                if e["event_type"] == "analysis_gap_recorded"
                and (e.get("payload") or {}).get("gap_kind") == "termination_uncertain_budget_retained"
            ]
            if budget_retained_events:
                incomplete_reasons.append("termination_uncertain_budget_retained")

            if second_opinion_pending:
                incomplete_reasons.append("second_opinion_pending")

            provisional_state = (
                "complete" if pre_gates_passed and not incomplete_reasons else "incomplete"
            )

            # RUN-LESSONS D3b: a complete run with structural residual
            # publishes WHAT it is NOT claiming — every count is the
            # same number the G1-2 pass message disclosed. Incomplete
            # runs carry no residual block (their gaps are already the
            # blocking subject of incomplete_reasons).
            complete_residual: Optional[Dict[str, Any]] = None
            if provisional_state == "complete":
                _res_counts = {
                    "uncovered_tail_overflow": len(overflow_holes),
                    "strong_signal_unexamined": len(
                        g1_ctx.get("unexamined_blockers") or []
                    ),
                    "unresolved_skipped_ranges": len(unresolved_skipped),
                    "declared_scope_categories": int(
                        g1_ctx.get("declared_scope_categories") or 0
                    ),
                    "unprocessed_units": max(
                        0,
                        len(g1_ctx.get("plan_units") or [])
                        - len(g1_ctx.get("completed_unit_ids") or []),
                    ),
                }
                if any(_res_counts.values()):
                    _res_counts["note"] = (
                        "complete-with-residual (RUN-LESSONS D3b): actionable coverage "
                        "book exhausted (unmet_context_units=0); the counts below are "
                        "disclosed structural residual with no in-run consumer"
                    )
                    complete_residual = _res_counts

            accounting_events = [
                e for e in events if e["event_type"] == "analysis_gap_recorded"
            ]
            # sf-007: COVERAGE.md leads with real holes, not the full
            # bookkeeping trail (which stays in the finalize value).
            # The interval-diff kind (`unmet_context`) merges here too --
            # the event list alone was blind to it (2026-12-12 review).
            coverage_summary["coverage_holes"] = (
                svc._coverage_hole_payloads(accounting_events)
                + svc._unmet_context_hole_payloads(missing_ranges_by_unit)
            )
            # SDR21-036 first screen: the terminal gap list is split from
            # the historical accounting trail, both counts shown.
            coverage_summary["coverage_gaps_total"] = len(accounting_events)
            # RUN-LESSONS D3b: first screen renders the same residual the
            # receipt disclosed (single source: the classification above).
            if complete_residual is not None:
                coverage_summary["complete_residual"] = complete_residual

            # SR-014 / DSR-070: assemble the real run statistics and hand them to
            # the report generator as self-review inputs. Every input below is
            # derived from the ledger / plan / findings — no fabricated defaults.
            run_stats = svc._build_run_stats(
                conn, run_id, events, plan_dict, manifest_dict,
                coverage_summary, cost_metrics, all_findings,
                empty_receipt_bytes=empty_receipt_bytes,
                run_path=run_path,
            )

            # SR-012: the report language recorded at prepare time governs the
            # dossier rendering; missing config falls back to 'en'.
            report_language = "en"
            try:
                with open(run_path / "config.json", "r", encoding="utf-8") as f:
                    report_language = json.load(f).get("report_language", "en") or "en"
            except (OSError, ValueError):
                pass

            # SDR21-009: capability matrix from run.json feeds the first-screen
            # host-capability warning (non-`enforced` dimensions must not be silent).
            capabilities_payload: Optional[Dict[str, Any]] = None
            try:
                with open(run_path / "run.json", "r", encoding="utf-8") as f:
                    capabilities_payload = (json.load(f) or {}).get("capabilities")
            except (OSError, ValueError):
                capabilities_payload = None

            lessons_filled = s6_metrics.build_lessons_markdown(
                svc.skill_dir,
                conn,
                run_id,
                manifest_dict,
                plan_dict,
                run_stats,
                all_findings,
                snapshot_id=manifest_dict.get("snapshot_id", ""),
                utc_now_iso_str=utc_now_iso(),
                provisional_state=provisional_state,
            )

            # --- §5.3 two-phase pipeline: STAGE first, gates, THEN publish ---
            def _stage_reports(state: str) -> Dict[str, Any]:
                """Build + stage Layer B1 deliverables + Layer B2 portable.json (no publish)."""
                rev_now = conn.execute("SELECT revision FROM runs WHERE run_id = ?", (run_id,)).fetchone()["revision"]
                generator = ReportGenerator(
                    run_id,
                    manifest_dict["snapshot_id"],
                    state,
                    art_mgr,
                    report_language=report_language,
                    salvaged_from_corrupt=salvaged_flag,
                    report_generation_id=next_report_gen_num,
                    knowledge_version=run_knowledge_ver,
                    revision=int(rev_now or 0),
                )
                staging_doc = generator.stage_for_finalize(
                    next_report_gen_num,
                    findings=all_findings,
                    coverage_summary=coverage_summary,
                    cost_metrics=cost_metrics,
                    events=events,
                    self_review_inputs=run_stats,
                    salvaged_from_corrupt=salvaged_flag,
                    lessons_md=lessons_filled,
                    capabilities=capabilities_payload,
                    extra_payloads=[
                        (kind, rel, False, content)
                        for kind, rel, content in dossier_payloads
                    ],
                )
                staging_doc["generator"] = generator
                staging_doc["run_state"] = state
                return staging_doc

            staging = _stage_reports(provisional_state)

            # --- §5.3 two-phase pipeline: gates on STAGED bytes, publish LAST ---
            def _evaluate_staged(cur_staging: Dict[str, Any]) -> Dict[str, Any]:
                """Evaluate real G3/G4 against staged content + ledger state.

                Returns gate verdicts and scan details; performs NO writes
                and publishes nothing. Any gate failure later aborts
                finalize with the previous完好 generation untouched.
                """
                marker = cur_staging["gen_marker"]
                payload_index = {
                    rel: content for _k, rel, _m, content in cur_staging["payloads"]
                }
                events_now = store.get_events(run_id)
                rev_now = conn.execute(
                    "SELECT revision FROM runs WHERE run_id = ?", (run_id,)
                ).fetchone()["revision"]
                max_event_rev = int(events_now[-1]["revision"]) if events_now else 0
                rev_consistent = (
                    len(events_now) == int(rev_now or 0)
                    and max_event_rev == int(rev_now or 0)
                )
                gen_rows = [
                    r["generation"]
                    for r in conn.execute(
                        """
                        SELECT DISTINCT generation FROM artifacts
                        WHERE run_id = ? AND generation IS NOT NULL AND generation != '0'
                          AND (kind LIKE 'report%' OR kind LIKE 'skill_review%' OR kind IN ('lessons', 'report', 'review', 'self_review'))
                        """,
                        (run_id,),
                    ).fetchall()
                ]
                # Pre-commit consistency: the generation about to be
                # registered must be NEW; existing rows belong to the prior
                # generation and are atomically replaced at commit.
                gen_consistent = all(g != marker for g in gen_rows)
                db_gen = marker if gen_consistent else "__generation_conflict__"
                try:
                    findings_bytes = payload_index.get("report/findings.json")
                    staged_findings = (
                        json.loads(findings_bytes.decode("utf-8"))
                        if findings_bytes is not None
                        else None
                    )
                    report_count = (
                        len(staged_findings)
                        if isinstance(staged_findings, list)
                        else len(all_findings)
                    )
                except (ValueError, UnicodeDecodeError):
                    report_count = len(all_findings)

                g3 = GateEngine().evaluate(
                    run_id,
                    "G3",
                    {
                        "report_findings_count": report_count,
                        "db_findings_count": ledger_findings_count,
                        "generation_id": marker,
                        "db_generation_id": db_gen,
                        "db_revision": max_event_rev,
                        "revision": rev_now,
                        "salvaged_from_corrupt": salvaged_flag,
                        "target_terminal": cur_staging["run_state"]
                        if "run_state" in cur_staging
                        else provisional_state,
                    },
                )

                detail = "staged reports absent"
                scan_clean = True
                report_bytes = payload_index.get("report/REPORT.md")
                if report_bytes is None:
                    detail = "staged REPORT.md missing from payloads"
                    scan_clean = False
                else:
                    rep_text = report_bytes.decode("utf-8", errors="replace")
                    if marker not in rep_text:
                        detail = f"staged REPORT.md does not carry generation {marker}"
                        scan_clean = False
                    elif mask_secrets(rep_text) != rep_text:
                        scan_clean = False
                        detail = "staged REPORT.md failed the sanitization spot check"
                    else:
                        detail = "staged reports verified"

                if scan_clean and detail == "staged reports verified":
                    for rel_path, content_bytes in payload_index.items():
                        if rel_path.endswith("portable.json"):
                            continue  # Layer B2 boundary checked separately
                        if not rel_path.startswith(("report/", "skill-review/SKILL-REVIEW")):
                            continue
                        try:
                            b1_txt = content_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            continue
                        if mask_secrets(b1_txt) != b1_txt:
                            scan_clean = False
                            detail = f"Layer B1 secret literal detected in {rel_path}"
                            break

                review_present = "skill-review/SKILL-REVIEW.md" in payload_index
                portable_there = "skill-review/portable.json" in payload_index
                p_doc: Optional[Dict[str, Any]] = None
                layer_b2_ok = False
                if portable_there:
                    try:
                        loaded_p = json.loads(payload_index["skill-review/portable.json"].decode("utf-8"))
                        if isinstance(loaded_p, dict):
                            p_doc = loaded_p
                            if p_doc.get("revision") != int(rev_now or 0):
                                rev_consistent = False
                            layer_b2_ok, b2_errs = SecretMasker().check_layer_b2_clean(
                                p_doc,
                                forbidden_identifiers=list(svc._target_identity_tokens(run_path)),
                                require_export_locked=True,
                            )
                            if layer_b2_ok:
                                schema_v = SchemaValidator(load_schema("dossier_export", svc.schemas_dir)).validate(p_doc)
                                if schema_v:
                                    layer_b2_ok = False
                                    b2_errs = [str(v) for v in schema_v[:3]]
                            if not layer_b2_ok and detail == "staged reports verified":
                                detail = f"Layer B2 portable.json violation: {'; '.join(b2_errs[:3])}"
                    except (ValueError, UnicodeDecodeError):
                        layer_b2_ok = False
                if not gen_consistent:
                    detail = "generation id collides with a registered prior generation"

                g4 = GateEngine().evaluate(
                    run_id,
                    "G4",
                    {
                        "revision_consistent": rev_consistent and gen_consistent,
                        "export_sanitized_b1": scan_clean and detail == "staged reports verified",
                        "export_sanitized_b2": layer_b2_ok,
                        "portable_present": portable_there,
                        "skill_review_present": review_present,
                        "portable_doc": p_doc,
                        "revision": rev_now,
                    },
                )
                if g4.status != "pass" and not g4.reason:
                    g4.reason = detail
                return {
                    "g3": g3,
                    "g4": g4,
                    "g4_detail": detail,
                    "post_rev": rev_now,
                }

            gate_eval = _evaluate_staged(staging)
            g3_res = gate_eval["g3"]
            g4_res = gate_eval["g4"]
            g4_detail = gate_eval["g4_detail"]

            if g3_res.status != "pass" or g4_res.status != "pass":
                # §5.3: any post-staging gate failure aborts the pipeline --
                # staging is discarded, the previous完好 generation stays
                # intact, and finalize fails loudly (publishing a dossier
                # that failed G3/G4 would violate the evidence chain).
                staging["generator"].cleanup_staged(staging)
                for _gate in (g3_res, g4_res):
                    store.append_event(
                        run_id,
                        "gate_evaluated",
                        {
                            "gate_id": _gate.gate_id,
                            "status": _gate.status,
                            "revision": gate_eval["post_rev"],
                            "reason": _gate.reason or g4_detail,
                            "failed_checks": [
                                {"check_id": c.check_id, "message": c.message}
                                for c in getattr(_gate, "checks", [])
                                if getattr(c, "status", "") != "pass"
                            ],
                        },
                    )
                raise StorageError(
                    f"finalize aborted by post-staging gate failure: "
                    f"G3={g3_res.status} ({g3_res.reason}) G4={g4_res.status} ({g4_res.reason or g4_detail})"
                    f"; the run stays parked at 'finalizing' (state_transitions "
                    f"finalizing->finalizing) so a corrected dossier can re-enter finalize"
                )

            for _gate in (g3_res, g4_res):
                store.append_event(
                    run_id,
                    "gate_evaluated",
                    {
                        "gate_id": _gate.gate_id,
                        "status": _gate.status,
                        "revision": gate_eval["post_rev"],
                        "reason": _gate.reason or g4_detail,
                        "failed_checks": [
                            {"check_id": c.check_id, "message": c.message}
                            for c in getattr(_gate, "checks", [])
                            if getattr(c, "status", "") != "pass"
                        ],
                    },
                )
            final_state = (
                "complete"
                if (
                    pre_gates_passed
                    and g3_res.status == "pass"
                    and g4_res.status == "pass"
                    and not incomplete_reasons
                    and not salvaged_flag
                )
                else "incomplete"
            )

            # (2026-12-15 review: the former `final_state != provisional_state`
            # re-staging branch was unreachable — any G3/G4 failure raises
            # at the post-staging gate check above, and salvaged_flag is
            # subsumed into incomplete_reasons, so the two states are
            # equal whenever control reaches here.)

            # All gates passed: publish (Phase C) — the SINGLE commit point
            # (`A2`): one ledger transaction registers the complete artifact
            # manifest, advances report_generation_id, and records the
            # terminal state. Readers resolve the committed generation dir;
            # legacy fixed paths are mirrored best-effort afterwards.
            staging["generator"].commit_staged(
                staging,
                final_state=final_state,
                state_reason=reason or f"finalized:{final_state}",
            )
            gen_id = staging["gen_marker"]

            return {
                "run_id": run_id,
                "final_state": final_state,
                "generation_id": gen_id,
                "report_generation_id": next_report_gen_num,
                "gates": {
                    "G1": g1_res.status,
                    "G2": g2_res.status,
                    "G3": g3_res.status,
                    "G4": g4_res.status,
                },
                "incomplete_reasons": incomplete_reasons,
                "complete_residual": complete_residual,
                "unverified": unverified,
                "verify": verify_stats,
                "second_opinion_pending": second_opinion_pending,
                "coverage_gaps": [e["payload"] for e in accounting_events],
                # Signal split (`RUN-LESSONS sf-004`): coverage_holes lists
                # only real holes (uncovered-tail overflow, skipped ranges,
                # quarantined/lost work); coverage_gaps stays the full
                # append-only accounting trail incl. bookkeeping noise.
                # Same predicate as the COVERAGE.md input (F12 single source).
                "coverage_holes": (
                    svc._coverage_hole_payloads(accounting_events)
                    + svc._unmet_context_hole_payloads(missing_ranges_by_unit)
                ),
                "budget_retained": [e["payload"] for e in budget_retained_events],
            }
