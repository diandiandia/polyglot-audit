"""Regression tests for V2.1 runtime & auditability fixes.

Covers:
1. `CostTracker._six_ten_metrics` computing non-zero `invalid_task_ratio` from
   `quarantined_tasks` and `failed_tasks` in `loss_stats`.
2. `BudgetLedger.calibrate_backpressure` throttling and
   `BudgetLedger.refresh_backpressure` releasing `throttle_hunt` once the
   queued verify backlog drains.
3. `pause --reclaim` immediately expiring/releasing active `in_session` claims.
4. `finalize` producing schema-valid `v2.1` `F-UNVERIFIED-*` findings and
   publishing Layer A `candidates/chain-export.json` registered in `artifacts`.
5. `run(..., enable_s4=True)` skipping S4 execution when run transitions to `paused`.
6. Driver `heterogeneous` second-opinion prompts injecting reverse-challenge guidance.
7. `RunConfig.verify_max_files` wired from `config.json` to variant search
   (`schema_version == "2.1"`).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"
SKILL_SCRIPTS = SKILL_DIR / "scripts"
AUDIT_PY = SKILL_SCRIPTS / "audit.py"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import InvalidInputError, LedgerCorruptError  # noqa: E402
from auditkit.contracts.schema_validator import load_schema, validate  # noqa: E402
from auditkit.ledger.budget import BudgetLedger  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.event_store import EventStore  # noqa: E402
from auditkit.ledger.locks import ControlInbox  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402
from auditkit.reporting.cost import CostTracker  # noqa: E402


VULN_PY = """\
import pickle

def load_user_blob(raw_bytes):
    return pickle.loads(raw_bytes)
"""


def _make_config(
    target: Path,
    run_dir: Path,
    *,
    enable_s4: bool = False,
    verify_max_files: int | None = None,
    bucket_2_verify: int = 25,
    bucket_1_hunt: int = 25,
) -> dict:
    cfg = {
        "schema_version": "2.1",
        "target": str(target),
        "run_dir": str(run_dir),
        "report_language": "en",
        "coverage_strategy": "exhaustive",
        "enable_s4": bool(enable_s4),
        "scope": {"include": ["*.py"], "exclude": []},
        "budgets": {
            "bucket_1_hunt": bucket_1_hunt,
            "bucket_2_verify": bucket_2_verify,
            "bucket_3_escalate": 4,
        },
        "safety_acceptance": {
            "allow_unverified_execution": False,
            "allow_unverified_network": False,
            "allow_unverified_write": False,
            "user_approved": True,
        },
    }
    if verify_max_files is not None:
        cfg["verify_max_files"] = int(verify_max_files)
    return cfg


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(AUDIT_PY)] + args,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestV21FixesRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-fixes-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cost_tracker_invalid_task_ratio_reflects_quarantined_and_failed(self):
        tracker = CostTracker()
        tracker.set_executed_tasks({"hunt": 4, "verify": 6})
        tracker.set_loss_stats(
            {"executed_tasks": 10, "quarantined_tasks": 1, "failed_tasks": 1, "retried_tasks": 0}
        )
        metrics = tracker.compute_metrics(100, 1)
        six_ten = metrics["six_ten_metrics"]
        self.assertEqual(six_ten["invalid_task_ratio"]["status"], "computed")
        self.assertAlmostEqual(six_ten["invalid_task_ratio"]["value"], 0.2, places=6)

    def test_budget_backpressure_calibrate_and_refresh_release(self):
        target = self.tmp / "src_bp"
        run_dir = self.tmp / "run_bp"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, bucket_2_verify=4)
        )
        run_id = prep["run_id"]

        with get_db_connection(run_dir / "events.db") as conn:
            budget = BudgetLedger(conn)
            # Trigger throttle with high candidate rate and pending verify > bucket_2_verify remaining (4).
            res = budget.calibrate_backpressure(
                run_id,
                completed_hunt_units=2,
                candidates_produced=4,
                pending_hunt_units=4,
                pending_verify_tasks=5,
            )
            self.assertTrue(res["throttle_hunt"])
            self.assertTrue(budget.is_hunt_throttled(run_id))

            # Clear verify backlog (pending_verify_tasks == 0 in DB) and release backpressure.
            conn.execute(
                "UPDATE tasks SET state = 'done' WHERE run_id = ? AND kind IN ('verify', 'connect')",
                (run_id,),
            )
            conn.commit()
            still_throttled = budget.refresh_backpressure(run_id)
            self.assertFalse(still_throttled)
            self.assertFalse(budget.is_hunt_throttled(run_id))

    def test_coverage_hole_predicate_single_source(self):
        """sf-004/sf-007 / F12: one shared predicate decides holes vs
        bookkeeping -- coverage/termination gaps are holes; overflow-family
        records only when program-side disposition classifies uncovered_tail."""
        events = [
            {"event_type": "analysis_gap_recorded", "payload": {"gap_kind": "coverage_gap", "reason": "r"}},
            {
                "event_type": "analysis_gap_recorded",
                "payload": {"gap_kind": "packet_overflow", "reason": "split into chunk", "disposition": "queued_followup"},
            },
            {"event_type": "analysis_gap_recorded", "payload": {"gap_kind": "hunter_overflow", "reason": "cap reached"}},
            {
                "event_type": "analysis_gap_recorded",
                "payload": {"gap_kind": "skipped_ranges", "reason": "retry scheduled", "disposition": "queued_followup"},
            },
            {"event_type": "analysis_gap_recorded", "payload": {"gap_kind": "unexamined_categories", "reason": "lib consumers"}},
            {"event_type": "analysis_gap_recorded", "payload": None},
        ]
        holes = AuditAppService._coverage_hole_payloads(events)
        self.assertEqual([h["gap_kind"] for h in holes], ["coverage_gap", "hunter_overflow"])

    def test_connector_pairing_estimate_scales_with_pending_set(self):
        """X-03 (2026-12-10): the pairing budget no longer truncates real large
        pending sets at the fixed 200 -- small sets get exact work, large sets
        scale to the generous hard cap."""
        from auditkit.app.service import (
            CONNECTOR_EVALUATION_CAP,
            CONNECTOR_EVALUATION_SCALE_CAP,
            connector_pairing_estimate,
        )

        # Small run: the exact work, never truncated by the floor.
        self.assertEqual(connector_pairing_estimate(10, 15), 150)
        self.assertEqual(connector_pairing_estimate(0, 0), 0)
        # The real incident shape (~740 frontiers x ~500 probes): no longer
        # capped at 200.
        self.assertEqual(connector_pairing_estimate(740, 500), CONNECTOR_EVALUATION_SCALE_CAP)
        self.assertGreater(
            connector_pairing_estimate(740, 500), CONNECTOR_EVALUATION_CAP
        )
        # Still bounded: runaway O(n^2) sets hit the hard ceiling.
        self.assertEqual(connector_pairing_estimate(5000, 5000), CONNECTOR_EVALUATION_SCALE_CAP)
        # Reserve never exceeds the actual work.
        self.assertEqual(connector_pairing_estimate(3, 4), 12)

    def test_error_detector_counts_true_failures_only(self):
        """X-02 (2026-12-10): analysis accounting gaps are bookkeeping, not
        errors -- the error detector counts only true host/task failures and
        says so."""
        from auditkit.app.service import ERROR_EVENT_TYPES
        from auditkit.reporting.self_review import SelfReview

        self.assertEqual(
            ERROR_EVENT_TYPES, ("attempt_failed",),
            "analysis_gap_recorded accounting must not feed the error count",
        )
        anomalies = SelfReview().detect_error({"error_events": 78})
        self.assertEqual(len(anomalies), 1)
        self.assertIn("failure", anomalies[0]["evidence"])
        self.assertNotIn("error events recorded during the run", anomalies[0]["evidence"])
        # Zero true failures -> no anomaly at all (accounting gaps elsewhere).
        self.assertEqual(SelfReview().detect_error({"error_events": 0}), [])

    def test_knowledge_version_is_content_derived(self):
        """F4 / DSR-072: `knowledge_version` derives from the knowledge tree
        content (stable short hash), not a hardcoded constant -- editing any
        knowledge file changes the recorded version."""
        v1 = self.app._read_knowledge_version()
        self.assertTrue(v1.startswith("2.1-"))
        self.assertNotEqual(v1, "2.1.0")
        import tempfile as _tf

        with _tf.TemporaryDirectory() as td:
            original = self.app.knowledge_dir
            try:
                self.app.knowledge_dir = Path(td)
                note = Path(td) / "note.md"
                note.write_text("x", encoding="utf-8")
                v2 = self.app._read_knowledge_version()
                note.write_text("y", encoding="utf-8")
                v3 = self.app._read_knowledge_version()
            finally:
                self.app.knowledge_dir = original
            self.assertNotEqual(v2, v3)
            self.assertTrue(v2.startswith("2.1-"))

    def test_multi_bucket_topup_is_atomic(self):
        """F11: multi-bucket pairs settle in ONE transaction -- a failing later
        pair must roll back earlier pairs entirely (no partial application)."""
        target = self.tmp / "src_atomic"
        run_dir = self.tmp / "run_atomic"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        def _limits():
            with get_db_connection(run_dir / "events.db") as conn:
                return {
                    b["bucket_id"]: b["limit"]
                    for b in BudgetLedger(conn).get_summary(run_id)
                }

        before = _limits()
        with self.assertRaises(InvalidInputError):
            self.app.resume(
                run_id, str(run_dir), top_up=["bucket_2_verify=3", "bucket_9_bogus=1"]
            )
        self.assertEqual(_limits(), before)
        # Sanity: the valid multi-bucket path still applies both pairs.
        self.app.resume(run_id, str(run_dir), top_up=["bucket_1_hunt=2", "bucket_2_verify=3"])
        after = _limits()
        self.assertEqual(after["bucket_1_hunt"], before["bucket_1_hunt"] + 2)
        # B1 top-up syncs B2 (+2) on top of the explicit +3.
        self.assertEqual(after["bucket_2_verify"], before["bucket_2_verify"] + 3 + 2)

    def test_prepare_fanout_estimate_warns_and_names_knobs(self):
        """sf-002 / STR21-136: prepare estimates hunt packet fan-out
        (`est_hunt_packets`) and warns -- naming `packet_max_chars` and
        `resume --top-up` -- when the fan-out exceeds the bucket 1 limit."""
        target = self.tmp / "src_fanout"
        run_dir = self.tmp / "run_fanout"
        target.mkdir()
        # ~48 KB of small functions -> several packets under the 16000-char cap.
        big = "\n".join(
            f"def fan_{i}(a, b):\n    return a * {i} + b\n" for i in range(1600)
        )
        (target / "big.py").write_text(big, encoding="utf-8")
        (target / "v.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, bucket_1_hunt=1)
        )
        self.assertIsInstance(prep["est_hunt_packets"], int)
        self.assertGreaterEqual(prep["est_hunt_packets"], 2)
        self.assertTrue(prep["warnings"])
        self.assertIn("packet_max_chars", prep["warnings"][0])
        self.assertIn("resume --top-up", prep["warnings"][0])
        # No warning when the explicit limits already cover the estimates
        # (RUN-LESSONS 4run L1/L2 added verify-demand projection: provision
        # bucket_2 above est_hunt_packets * 4.4 so this case keeps testing the
        # original fan-out-knob contract).
        run_dir2 = self.tmp / "run_fanout_ok"
        cfg2 = _make_config(target, run_dir2, bucket_1_hunt=64, bucket_2_verify=400)
        cfg2["budgets"]["bucket_3_escalate"] = 20
        cfg2["packet_max_chars"] = 24000
        prep2 = self.app.prepare(
            str(target),
            str(run_dir2),
            cfg2,
        )
        self.assertEqual(prep2["warnings"], [])

    def test_pause_reclaim_releases_active_in_session_lease(self):
        target = self.tmp / "src_reclaim"
        run_dir = self.tmp / "run_reclaim"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        self.app.run(run_dir, run_id=run_id, host="session")
        offers = self.app.next(run_id, run_dir, batch_size=2)
        self.assertGreaterEqual(len(offers), 1)
        claimed_ids = [o["task_id"] for o in offers]

        # CLI pause --reclaim expires active claims and returns tasks to pending.
        proc = _run_cli(
            ["pause", "--format", "json", "--run-dir", str(run_dir), "--reclaim"]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        envelope = json.loads(proc.stdout)
        payload = envelope.get("value", envelope)
        self.assertEqual(payload["state"], "paused")
        self.assertGreaterEqual(len(payload.get("reclaimed_attempt_ids") or []), len(claimed_ids))

        with get_db_connection(run_dir / "events.db") as conn:
            states = {
                r["task_id"]: r["state"]
                for r in conn.execute("SELECT task_id, state FROM tasks WHERE run_id = ?", (run_id,)).fetchall()
            }
            for tid in claimed_ids:
                self.assertEqual(states[tid], "pending")

    def test_unverified_finding_schema_v21_and_chain_export_published(self):
        target = self.tmp / "src_unverified"
        run_dir = self.tmp / "run_unverified"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        with get_db_connection(run_dir / "events.db") as conn:
            queue = TaskQueue(conn)
            queue.enqueue(
                run_id,
                "verify:unverified_check",
                "verify",
                {
                    "schema_version": "2.1",
                    "task_id": "verify:unverified_check",
                    "task_kind": "verify",
                    "verify_task_id": "verify:unverified_check",
                    "input": {
                        "candidate": {
                            "candidate_id": "C-UNV-1",
                            "unit_id": "U-1",
                            "issue_id": "CWE-502",
                            "source_kind": "http_param",
                            "source": {"path": "app.py", "line": 3, "symbol": "raw_bytes"},
                            "sink": {"path": "app.py", "line": 4, "symbol": "pickle.loads"},
                        },
                    },
                },
                priority=90.0,
                validate_spec=False,
            )

        fin = self.app.finalize(run_id, run_dir)
        self.assertEqual(fin.get("final_state") or fin.get("state"), "incomplete")

        finding_schema = load_schema("finding")
        findings_files = list((run_dir / "findings").glob("F-UNVERIFIED-*.json")) + list(
            (run_dir / "findings").glob("F-UNVERIFIED-*/record.json")
        )
        self.assertGreaterEqual(len(findings_files), 1)
        for fp in findings_files:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            self.assertEqual(obj.get("schema_version"), "2.1")
            errs = validate(obj, finding_schema)
            self.assertEqual(errs, [], f"F-UNVERIFIED schema errors: {errs}")

        chain_export = run_dir / "candidates" / "chain-export.json"
        self.assertTrue(chain_export.is_file(), "candidates/chain-export.json must be published")
        with get_db_connection(run_dir / "events.db") as conn:
            art = conn.execute(
                "SELECT relative_path, layer FROM artifacts WHERE run_id = ? AND relative_path = ?",
                (run_id, "candidates/chain-export.json"),
            ).fetchone()
            self.assertIsNotNone(art)
            self.assertEqual(art["layer"], "A")

    def test_run_enable_s4_skips_when_paused(self):
        target = self.tmp / "src_s4_paused"
        run_dir = self.tmp / "run_s4_paused"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, enable_s4=True)
        )
        run_id = prep["run_id"]

        def _pause_mid_loop(claim):
            ControlInbox(run_dir).deposit("pause", {"run_id": run_id, "reason": "mid_loop_pause"})
            kind = (claim.get("spec") or {}).get("task_kind") or claim.get("kind") or "recon"
            return {
                "schema_version": "2.1",
                "task_id": claim["task_id"],
                "attempt_id": claim["attempt_id"],
                "snapshot_id": prep["snapshot_id"],
                "unit_id": claim.get("spec", {}).get("unit_id", "U-0"),
                "kind": kind,
                "cards_cited": ["other:unit-test"],
                "coverage": {"supplied_ranges": []},
                "records": [],
                "overflow": [],
            }

        called = []
        with mock.patch.object(
            self.app,
            "_execute_s4_prove_if_enabled",
            side_effect=lambda *a, **kw: called.append(True),
        ):
            res = self.app.run(
                run_dir,
                run_id=run_id,
                host="driver",
                enable_s4=True,
                execute_fn=_pause_mid_loop,
            )
        self.assertEqual(res["state"], "paused")
        self.assertEqual(called, [], "S4 must not execute when run state is paused")

    def test_driver_heterogeneous_second_opinion_injects_reverse_challenge(self):
        target = self.tmp / "src_so_prompt"
        run_dir = self.tmp / "run_so_prompt"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        self.app.run(run_dir, run_id=run_id, host="session")
        offers = self.app.next(run_id, run_dir, batch_size=1)
        self.assertGreaterEqual(len(offers), 1)
        rel_pkt = offers[0].get("packet_ref") or f"tasks/{offers[0]['task_id']}/packet.json"
        claim = {
            "task_id": offers[0]["task_id"],
            "attempt_id": offers[0]["attempt_id"],
            "packet_ref": rel_pkt,
            "spec": {"second_opinion": True, "second_opinion_strategy": "heterogeneous"},
        }
        driver_prompt = self.app._build_worker_prompt(claim, run_dir, driver_mode=True)
        session_prompt = self.app._build_worker_prompt(claim, run_dir, driver_mode=False)
        self.assertIn("Driver Single-Model Adversarial Second Opinion", driver_prompt)
        self.assertIn("reverse-challenge", driver_prompt)
        self.assertNotIn("Driver Single-Model Adversarial Second Opinion", session_prompt)

    def test_verify_max_files_wired_and_variant_search_v21(self):
        target = self.tmp / "src_vmax"
        run_dir = self.tmp / "run_vmax"
        target.mkdir()
        for idx in range(5):
            (target / f"m{idx}.py").write_text(VULN_PY, encoding="utf-8")
        self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, verify_max_files=2)
        )

        snapshot_data = self.app._load_snapshot_files(run_dir, max_files=2)
        finding = {
            "schema_version": "2.1",
            "finding_id": "F-VMAX-1",
            "title": "Unsafe pickle.loads",
            "issue_id": "CWE-502",
            "sink": {"path": "m0.py", "line": 4, "symbol": "pickle.loads"},
            "source": {"path": "m0.py", "line": 3, "symbol": "raw_bytes"},
        }
        cfg = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg.get("verify_max_files"), 2)
        self.app._attach_variant_search(finding, snapshot_data, max_files=cfg["verify_max_files"])
        vs = finding.get("variant_search") or {}
        self.assertEqual(vs.get("schema_version"), "2.1")
        self.assertTrue(vs.get("truncated"))

    def test_scope_include_double_star_matches_top_and_nested_files(self):
        from auditkit.inventory.rules import ExclusionRules

        eng = ExclusionRules(user_includes=["pkg/**/*.py"])
        self.assertFalse(eng.evaluate("pkg/top.py")[0], "dir/**/*.ext must match dir/top.py")
        self.assertFalse(eng.evaluate("pkg/sub/nested.py")[0])
        self.assertTrue(eng.evaluate("other/top.py")[0])

    def test_submit_rejects_mismatched_task_kind_and_recon_ingests_candidates(self):
        target = self.tmp / "src_kind_recon"
        run_dir = self.tmp / "run_kind_recon"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]
        self.app.run(run_dir, run_id=run_id, host="session")

        claims = self.app.next_batch(run_id, 5, run_dir=run_dir)
        recon_claim = next(c for c in claims if c["kind"] == "recon")
        pkt = json.loads((run_dir / recon_claim["packet_ref"]).read_text(encoding="utf-8"))
        # 1. Submitting wrong kind ('hunt' for a 'recon' task) must be rejected cleanly.
        wrong_res = {
            "schema_version": "2.1",
            "task_id": recon_claim["task_id"],
            "attempt_id": recon_claim["attempt_id"],
            "kind": "hunt",
            "cards_cited": ["other:unit-test"],
            "coverage": [{
                "schema_version": "2.1",
                "snapshot_id": prep["snapshot_id"],
                "unit_id": pkt.get("unit_id") or "recon-u",
                "dimension": "observed_read",
                "source": "worker",
                "ranges": [{"path": "app.py", "line_start": 1, "line_end": 4}],
                "confidence": "exact",
            }],
            "records": [],
            "overflow": [],
        }
        from auditkit.contracts.errors import ValidationRejected

        with self.assertRaises(ValidationRejected):
            self.app.submit(run_id, recon_claim["attempt_id"], wrong_res, run_dir=run_dir)

        # 2. Submitting valid recon with BOTH a guard record and a candidate must enqueue verify!
        good_res = dict(
            wrong_res,
            kind="recon",
            cards_cited=["py-01"],
            records=[
                {
                    "guard_id": "g-1",
                    "status": "unknown",
                    "mechanism": "no auth middleware",
                    "anchors": [{"path": "app.py", "line": 1}],
                    "applicability": "global",
                    "exceptions": [],
                },
                {
                    "candidate_id": "C-RECON-1",
                    "issue": "CWE-502",
                    "source": {
                        "path": "app.py",
                        "line": 3,
                        "symbol": "raw_bytes",
                        "kind": "http_param",
                        "control": "untrusted",
                    },
                    "sink": {
                        "path": "app.py",
                        "line": 4,
                        "symbol": "pickle.loads",
                        "kind": "deser",
                        "effect": "code_execution",
                    },
                    "steps": [
                        {"path": "app.py", "line": 3, "role": "source", "note": "entry"},
                        {"path": "app.py", "line": 4, "role": "sink", "note": "pickle.loads"},
                    ],
                    "guard_analysis": "No auth or signature check before pickle.loads",
                    "impact_claim": "Arbitrary code execution",
                    "open_questions": ["Verify raw_bytes reachability"],
                    "provenance": {"hunt_tasks": [recon_claim["task_id"]]},
                },
            ],
        )
        self.app.submit(run_id, recon_claim["attempt_id"], good_res, run_dir=run_dir)
        with get_db_connection(run_dir / "events.db") as conn:
            vrows = conn.execute(
                "SELECT task_id, spec_json FROM tasks WHERE run_id = ? AND kind = 'verify'",
                (run_id,),
            ).fetchall()
            self.assertGreaterEqual(len(vrows), 1)
            # Claiming verify packet exposes the service-computed fingerprint as a
            # trusted prompt section (never the budget-capped derived segment) &
            # top-level cards_cited contract.
            v_claims = self.app.next_batch(run_id, 1, run_dir=run_dir)
            self.assertEqual(v_claims[0]["kind"], "verify")
            vpkt = json.loads((run_dir / v_claims[0]["packet_ref"]).read_text(encoding="utf-8"))
            self.assertIn("Precomputed Fingerprint (trusted", vpkt["prompt_text"])
            self.assertNotIn("verify_precomputed_metadata", vpkt["prompt_text"])
            self.assertIn("cards_cited", vpkt["output_contract"])

    def test_next_auto_reclaims_expired_and_reports_budget_exhausted_stop_reason(self):
        target = self.tmp / "src_next_auto"
        run_dir = self.tmp / "run_next_auto"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        # Omitted budgets -> prepare auto-sizes b1_default >= dispatch + recon.
        cfg_auto = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*.py"], "exclude": []},
            "safety_acceptance": _make_config(target, run_dir)["safety_acceptance"],
        }
        prep = self.app.prepare(str(target), str(run_dir), cfg_auto)
        run_id = prep["run_id"]
        self.app.run(run_dir, run_id=run_id, host="session")

        with get_db_connection(run_dir / "events.db") as conn:
            t_total = conn.execute(
                "SELECT count(*) FROM tasks WHERE run_id = ? AND bucket_id = 'bucket_1_hunt'",
                (run_id,),
            ).fetchone()[0]
            b1_lim = conn.execute(
                "SELECT limit_val FROM budget_dimensions WHERE run_id = ? AND dimension = 'bucket_1_hunt'",
                (run_id,),
            ).fetchone()[0]
            self.assertGreater(b1_lim, t_total)

        # Claim 1 task with already-expired lease -> next_batch auto-reclaims in active state!
        c1 = self.app.next_batch(run_id, 1, run_dir=run_dir, lease_seconds=0)
        self.assertEqual(len(c1), 1)
        with get_db_connection(run_dir / "events.db") as conn:
            conn.execute(
                "UPDATE attempts SET expires_at = '2020-01-01T00:00:00+00:00' WHERE attempt_id = ?",
                (c1[0]["attempt_id"],),
            )
            conn.commit()
        c2 = self.app.next_batch(run_id, 5, run_dir=run_dir)
        self.assertTrue(any(c["task_id"] == c1[0]["task_id"] for c in c2))

        # Exhaust bucket_1_hunt deliberately and verify CLI `next` reports stop_reason='budget_exhausted'.
        with get_db_connection(run_dir / "events.db") as conn:
            conn.execute(
                "UPDATE attempts SET status = 'expired' WHERE attempt_id IN (SELECT attempt_id FROM attempts)"
            )
            conn.execute("UPDATE tasks SET state = 'pending' WHERE run_id = ?", (run_id,))
            conn.execute(
                "UPDATE budget_dimensions SET reserved = limit_val WHERE run_id = ? AND dimension = 'bucket_1_hunt'",
                (run_id,),
            )
            conn.commit()
        proc = _run_cli(["next", "--format", "json", "--run-dir", str(run_dir), "--batch", "2"])
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        val = json.loads(proc.stdout)["value"]
        self.assertEqual(val["claims"], [])
        self.assertEqual(val["stop_reason"], "budget_exhausted")
        self.assertGreater(val["remaining_pending"], 0)
        self.assertIn("bucket_1_hunt", val["budget_exhausted_buckets"])

    def test_security_issues_lessons_populated_and_consolidate_runs(self):
        import hashlib

        target = self.tmp / "src_cons"
        r1 = self.tmp / "run_c1"
        r2 = self.tmp / "run_c2"
        out_cons = self.tmp / "consolidated_out"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        file_sha = hashlib.sha256(VULN_PY.encode("utf-8")).hexdigest()

        for rdir in (r1, r2):
            prep = self.app.prepare(str(target), str(rdir), _make_config(target, rdir))
            run_id = prep["run_id"]
            # sf-002 / STR21-136: the estimate keys are always disclosed.
            self.assertIsInstance(prep["est_hunt_packets"], int)
            self.assertIsInstance(prep["warnings"], list)
            self.app.run(rdir, run_id=run_id, host="session")
            # A recorded coverage gap (accounting trail) -> a real hole signal
            # (sf-004/sf-007 split): COVERAGE.md leads with it, the finalize
            # value splits it out of `coverage_gaps`.
            with get_db_connection(rdir / "events.db") as conn:
                EventStore(conn).append_event(
                    run_id,
                    "analysis_gap_recorded",
                    {
                        "gap_kind": "coverage_gap",
                        "reason": "uncovered tail after worker loss (synthetic for legend test)",
                        "path": "app.py",
                    },
                )
            finding = {
                "schema_version": "2.1",
                "finding_id": f"F-CONS-{rdir.name}",
                "candidate_refs": ["C-1"],
                "fingerprint": {
                    "algo": "sha256",
                    "digest": file_sha,
                    "issue_id": "CWE-502",
                    "normalized_sink_path": "app.py",
                    "normalized_sink_symbol": "pickle.loads",
                    "source_kind": "http_param",
                },
                "verdict": "confirmed",
                "evidence_level": "E2",
                "title": "Unsafe pickle deserialization",
                "issue": "CWE-502",
                "languages": ["python"],
                "source": {"path": "app.py", "line": 3, "symbol": "raw_bytes", "kind": "http_param"},
                "sink": {"path": "app.py", "line": 4, "symbol": "pickle.loads", "kind": "deser"},
                "steps": [
                    {"path": "app.py", "line": 3, "role": "source", "note": "raw user input"},
                    {"path": "app.py", "line": 4, "role": "sink", "note": "pickle.loads(raw_bytes)"},
                ],
                "remediation": {"summary": "Replace pickle with json.loads on strict schema."},
                "anchors": [
                    {
                        "snapshot_id": prep["snapshot_id"],
                        "path": "app.py",
                        "line_start": 4,
                        "line_end": 4,
                        "file_sha256": file_sha,
                        "symbol": "pickle.loads",
                    }
                ],
                "rating": {
                    "schema_version": "2.1",
                    "impact": 4,
                    "exploitability": 4,
                    "factor_reasons": {"impact_why": "RCE", "exploitability_why": "direct input"},
                    "calculated_severity": "Critical",
                    "final_severity": "Critical",
                    "calculated_urgency": "P0",
                    "final_urgency": "P0",
                },
                "provenance": {"hunt_tasks": ["H-1"], "verify_tasks": ["V-1"], "verify_attempt_id": "att-v1"},
            }
            fin = self.app.finalize(run_id, rdir, findings=[finding])
            # sf-004 signal split: the hole is in coverage_holes, the trail in coverage_gaps.
            self.assertIn("coverage_holes", fin)
            self.assertTrue(fin["coverage_holes"])
            self.assertTrue(fin["coverage_gaps"])

        sec_single = (r1 / "report" / "SECURITY-ISSUES.md").read_text(encoding="utf-8")
        self.assertIn("F-CONS-run_c1", sec_single)
        self.assertIn("Replace pickle with json.loads", sec_single)
        rep_single = (r1 / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Replace pickle with json.loads", rep_single)
        lessons_single = (r1 / "report" / "lessons.md").read_text(encoding="utf-8")
        self.assertNotIn("**: \n", lessons_single)
        self.assertIn("[telemetry]", lessons_single)
        # sf-007 / STR21-134: COVERAGE.md carries the dimension-semantics legend
        # (union-of-lines caveat) and a coverage-holes section ahead of the ledger.
        cov_single = (r1 / "report" / "COVERAGE.md").read_text(encoding="utf-8")
        self.assertIn("Dimension semantics", cov_single)
        self.assertIn("union of lines, not sums", cov_single)
        self.assertIn("`context_supplied`: union of lines supplied to worker packets", cov_single)
        self.assertIn("## Coverage holes", cov_single)
        self.assertIn("app.py", cov_single)

        proc = _run_cli([
            "report", "--format", "json",
            "--run-dir", str(r1),
            "--merge-runs", str(r2),
            "--out-dir", str(out_cons),
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        val = json.loads(proc.stdout)["value"]
        self.assertEqual(val["runs_consolidated"], 2)
        self.assertEqual(val["total_findings_dedup"], 1)
        self.assertTrue((out_cons / "FINAL-SECURITY-ISSUES.md").is_file())
        self.assertTrue((out_cons / "FINAL-LESSONS.md").is_file())

    def test_packet_output_contracts_match_authoritative_schemas(self):
        from auditkit.analysis.packets import ROLE_OUTPUT_CONTRACTS, _WORKER_ENVELOPE_CONTRACT
        from auditkit.contracts.semantic_validator import ALLOWED_BLOCKERS, CLOSED_VERDICT_LEVEL_MATRIX

        finding_schema = load_schema("finding")
        wr_schema = load_schema("worker_result")
        schema_blockers = tuple(finding_schema["properties"]["blockers"]["items"]["enum"])
        self.assertEqual(schema_blockers, ALLOWED_BLOCKERS)
        for blocker in ALLOWED_BLOCKERS:
            self.assertIn(blocker, ROLE_OUTPUT_CONTRACTS["verify"])
        for stale in ("unverified_sanitizer", "indirect_dispatch"):
            self.assertNotIn(stale, ROLE_OUTPUT_CONTRACTS["verify"])
        for verdict in CLOSED_VERDICT_LEVEL_MATRIX:
            self.assertIn(verdict, ROLE_OUTPUT_CONTRACTS["verify"])
        for req_key in wr_schema["required"]:
            self.assertIn(req_key, _WORKER_ENVELOPE_CONTRACT)
        for kind_val in wr_schema["properties"]["kind"]["enum"]:
            self.assertIn(kind_val, _WORKER_ENVELOPE_CONTRACT)
        for disp in wr_schema["$defs"]["signal_disposition"]["properties"]["disposition"]["enum"]:
            self.assertIn(disp, ROLE_OUTPUT_CONTRACTS["triage"])
        for c_stat in wr_schema["$defs"]["connection"]["properties"]["status"]["enum"]:
            self.assertIn(c_stat, ROLE_OUTPUT_CONTRACTS["connect"])
        self.assertNotIn("incompatible", ROLE_OUTPUT_CONTRACTS["connect"])
        self.assertNotIn("synthesized_candidate", ROLE_OUTPUT_CONTRACTS["connect"])
        self.assertNotIn("record_type:", ROLE_OUTPUT_CONTRACTS["hunt"])

    def test_next_stop_reason_all_branches_and_multifile_recon_budget(self):
        target = self.tmp / "src_recon_multi"
        run_dir = self.tmp / "run_recon_multi"
        target.mkdir()
        filler = "# padding comment line for synthetic unit sizing\n"
        for i in range(4):
            (target / f"mod_{i}.py").write_text(VULN_PY + filler * 18, encoding="utf-8")
        cfg = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*.py"], "exclude": []},
            "packet_continuation_budget_chars": 512,
            "safety_acceptance": _make_config(target, run_dir)["safety_acceptance"],
        }
        prep = self.app.prepare(str(target), str(run_dir), cfg)
        run_id = prep["run_id"]
        self.app.run(run_dir, run_id=run_id, host="session")

        # Draining the entire run with no explicit budgets succeeds without budget_exhausted.
        in_flight = []
        p_claims = _run_cli(["next", "--format", "json", "--run-dir", str(run_dir), "--batch", "20"])
        self.assertEqual(p_claims.returncode, 0, p_claims.stderr or p_claims.stdout)
        v1 = json.loads(p_claims.stdout)["value"]
        self.assertEqual(v1["stop_reason"], "claims_dispatched")
        in_flight.extend(v1["claims"])

        # Drain any remaining pending tasks until waiting_in_flight or empty
        while True:
            pn = _run_cli(["next", "--format", "json", "--run-dir", str(run_dir), "--batch", "20"])
            self.assertEqual(pn.returncode, 0, pn.stderr or pn.stdout)
            vn = json.loads(pn.stdout)["value"]
            if not vn["claims"]:
                self.assertEqual(vn["stop_reason"], "waiting_in_flight")
                self.assertGreater(vn["in_flight"], 0)
                break
            self.assertEqual(vn["stop_reason"], "claims_dispatched")
            in_flight.extend(vn["claims"])

        for c in in_flight:
            self.app.submit(
                run_id,
                c["attempt_id"],
                {
                    "schema_version": "2.1",
                    "task_id": c["task_id"],
                    "attempt_id": c["attempt_id"],
                    "kind": c["kind"],
                    "cards_cited": ["other:unit-test"],
                    "coverage": [],
                    "records": [],
                    "overflow": [],
                },
                run_dir=run_dir,
            )

        p_done = _run_cli(["next", "--format", "json", "--run-dir", str(run_dir), "--batch", "5"])
        self.assertEqual(p_done.returncode, 0, p_done.stderr or p_done.stdout)
        vd = json.loads(p_done.stdout)["value"]
        self.assertEqual(vd["claims"], [])
        self.assertEqual(vd["stop_reason"], "queue_drained")
        self.assertEqual(vd["remaining_pending"], 0)
        self.assertEqual(vd["in_flight"], 0)

    def test_consolidate_handles_mixed_lesson_tables_and_token_dict(self):
        from auditkit.reporting.consolidate import consolidate_runs

        p1 = self.tmp / "cons_part1"
        out_dir = self.tmp / "cons_merged"
        (p1 / "report").mkdir(parents=True)
        (p1 / "skill-review").mkdir(parents=True)
        (p1 / "run.json").write_text(json.dumps({"run_id": "run-m1", "snapshot_id": "snp-m1"}), encoding="utf-8")
        (p1 / "report" / "findings.json").write_text("[]", encoding="utf-8")
        (p1 / "skill-review" / "portable.json").write_text(
            json.dumps({
                "metrics": {"token_total": {"reason": "no token telemetry", "value": None}},
                "coverage": {"context_coverage_ratio": 0.95, "cards_cited_distinct": 0},
            }),
            encoding="utf-8",
        )
        (p1 / "report" / "lessons.md").write_text(
            "# Lessons\n\n## 二、自审摘要\n\n- **[medium] cost**: \n- **[error]** schema reject observed\n\n"
            "## 三、已确认修改记录\n\n| # | 轮次 | 现象 | 根因 | 修复 | 回归测试 | 状态 |\n|---|---|---|---|---|---|---|\n"
            "| `L-01` | R1 | dropped recon cand | hunt-only path | shared helper | test_x | done |\n\n"
            "## 四、开放问题\n\n| # | 证据 | 影响 | 建议修复方向 | 状态 |\n|---|---|---|---|---|\n"
            "| `AUTO-01` | `events.db attempt_failed` (2 次) | rejected | fix contract | 自动记录 |\n",
            encoding="utf-8",
        )
        res = consolidate_runs([p1], output_dir=out_dir)
        les_md = res["consolidated_lessons_md"]
        self.assertIn("null (no token telemetry)", les_md)
        self.assertNotIn("{'reason':", les_md)
        self.assertNotIn("**[medium] cost**:", les_md)
        self.assertIn("`L-01` | `cons_part1` | dropped recon cand | hunt-only path | shared helper", les_md)
        self.assertIn("`AUTO-01` | `cons_part1` | `events.db attempt_failed` (2 次) | rejected | fix contract", les_md)

    def test_doctor_host_filter_selects_requested_adapter(self):
        all_caps = self.app.doctor(probe_cli=False)
        self.assertEqual(
            {c["adapter"] for c in all_caps},
            {"python_core", "claude_cli", "codex_cli", "in_session", "syntax_frontends"},
        )
        claude_only = self.app.doctor(probe_cli=False, host="claude")
        self.assertEqual(
            {c["adapter"] for c in claude_only},
            {"python_core", "claude_cli", "syntax_frontends"},
        )

    def test_build_worker_prompt_forbids_top_level_snapshot_and_unit_id(self):
        target = self.tmp / "src_prompt"
        run_dir = self.tmp / "run_prompt"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        self.app.run(run_dir, run_id=prep["run_id"], host="session")
        offers = self.app.next(prep["run_id"], run_dir, batch_size=1)
        prompt = self.app._build_worker_prompt(offers[0], run_dir, driver_mode=True)
        self.assertIn("do NOT place snapshot_id or unit_id at the top level", prompt)
        self.assertNotIn('"snapshot_id": "' + prep["snapshot_id"] + '", "unit_id":', prompt.split('"coverage":')[0])

    def test_derive_output_contract_conforms_to_task_spec_schema(self):
        from auditkit.analysis.packets import derive_output_contract
        from auditkit.contracts.schema_validator import SchemaValidator

        ts_schema = load_schema("task_spec")
        oc_schema = {
            "$schema": ts_schema["$schema"],
            "$defs": ts_schema["$defs"],
            "$ref": "#/$defs/output_contract",
        }
        validator = SchemaValidator(oc_schema)
        for role in ("recon", "hunt", "verify", "prove", "triage", "connect"):
            contract = derive_output_contract(role)
            self.assertEqual(validator.validate(contract), [], f"role={role} failed output_contract schema")

    def test_driver_production_adapters_receive_stripped_schema_and_flags(self):
        from auditkit.hosts.driver_protocol import build_driver_adapter

        target = self.tmp / "src_drv"
        run_dir = self.tmp / "run_drv"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))

        captured = {}

        def _capture_loop(_self, run_id, run_path, exec_fn, *, adapter=None, **_kw):
            captured["adapter"] = adapter
            return {}

        for host in ("claude", "codex"):
            with mock.patch.object(AuditAppService, "_resolve_host_binary", return_value=f"/opt/fake/{host}"), \
                    mock.patch.object(AuditAppService, "run_dispatch_loop", _capture_loop):
                self.app.run(run_dir, run_id=prep["run_id"], host=host)
            ad = captured["adapter"]
            if host == "claude":
                argv = ad.build_command()
                self.assertIn("--add-dir", argv)
                self.assertIn("--json-schema", argv)
                schema_arg = json.loads(argv[argv.index("--json-schema") + 1])
                self.assertNotIn("x-untrusted-derived", json.dumps(schema_arg))
            else:
                self.assertTrue(ad.use_json_events)
                self.assertIsNotNone(ad.output_schema)
                self.assertNotIn("x-untrusted-derived", json.dumps(ad.output_schema))
                argv = ad.build_command(cwd_abs=str(self.tmp / "cwd"), schema_file="/tmp/s.json")
                self.assertIn("--json", argv)
                self.assertIn("--output-schema", argv)
        self.assertIsNotNone(build_driver_adapter("claude", "/bin/true"))

    def test_snapshot_from_partition_applies_scope_filter_and_passes_g0(self):
        target = self.tmp / "src_part"
        (target / "comp_a").mkdir(parents=True)
        (target / "comp_b").mkdir(parents=True)
        (target / "comp_a" / "a.py").write_text(VULN_PY, encoding="utf-8")
        (target / "comp_b" / "b.py").write_text(VULN_PY, encoding="utf-8")

        run_full = self.tmp / "run_full"
        cfg_full = _make_config(target, run_full)
        cfg_full["scope"] = {"include": ["*"], "exclude": []}
        prep_full = self.app.prepare(str(target), str(run_full), cfg_full)
        self.assertEqual(prep_full["denominators"]["snapshot_total"]["files"], 2)
        self.assertEqual(prep_full["denominators"]["plan_scoped_total"]["files"], 2)

        run_part_a = self.tmp / "run_part_a"
        cfg_part_a = _make_config(target, run_part_a)
        cfg_part_a["scope"] = {"include": ["comp_a/**"], "exclude": []}
        prep_a = self.app.prepare(
            str(target), str(run_part_a), cfg_part_a, snapshot_from=str(run_full)
        )
        self.assertEqual(prep_a["denominators"]["snapshot_total"]["files"], 2)
        self.assertEqual(prep_a["denominators"]["plan_scoped_total"]["files"], 1)
        plan_a = json.loads((run_part_a / "plan" / "plan.json").read_text(encoding="utf-8"))
        paths_a = {r["path"] for u in plan_a["units"] for r in u.get("ranges", [])}
        self.assertEqual(paths_a, {"comp_a/a.py"})

    def test_verify_max_hops_config_passthrough_and_soft_cap_demotion(self):
        from auditkit.contracts.semantic_validator import compute_finding_fingerprint
        from auditkit.snapshot.manifest import SnapshotManifest

        target = self.tmp / "src_hops"
        run_dir = self.tmp / "run_hops"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        cfg = _make_config(target, run_dir)
        cfg["verify_max_hops"] = 2
        prep = self.app.prepare(str(target), str(run_dir), cfg)
        run_id = prep["run_id"]
        self.app.run(run_dir, run_id=run_id, host="session")

        # Claim recon and submit a candidate so verify_spec gets max_hops=2
        offers = self.app.next(run_id, run_dir, batch_size=5)
        recon_c = [c for c in offers if c["kind"] == "recon"][0]
        manifest = SnapshotManifest.load_json(str(run_dir / "snapshot" / "manifest.json"))
        f_sha = manifest.files[0]["sha256"]
        self.app.submit(
            run_id,
            recon_c["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": recon_c["task_id"],
                "attempt_id": recon_c["attempt_id"],
                "kind": "recon",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [
                    {
                        "candidate_id": "cand-h1",
                        "issue": "deserialization",
                        "source": {"path": "app.py", "line": 3, "symbol": "load_user_blob", "kind": "http_param", "control": "user"},
                        "sink": {"path": "app.py", "line": 4, "symbol": "loads", "kind": "pickle", "effect": "rce"},
                        "steps": [
                            {"path": "app.py", "line": 3, "role": "source", "note": "s"},
                            {"path": "app.py", "line": 4, "role": "sink", "note": "k"},
                        ],
                        "guard_analysis": "none",
                        "impact_claim": "rce",
                        "open_questions": [],
                        "provenance": {"hunt_tasks": [recon_c["task_id"]]},
                    }
                ],
                "overflow": [],
            },
            run_dir=run_dir,
        )
        verify_offers = self.app.next(run_id, run_dir, batch_size=5)
        vc = [c for c in verify_offers if c["kind"] == "verify"][0]
        with get_db_connection(run_dir / "events.db") as conn:
            spec_row = conn.execute("SELECT spec_json FROM tasks WHERE task_id = ?", (vc["task_id"],)).fetchone()
        self.assertEqual(json.loads(spec_row["spec_json"]).get("max_hops"), 2)

        # Submit confirmed finding with 4 steps (> verify_max_hops=2) -> demoted to needs_validation E1
        fp = compute_finding_fingerprint("deserialization", "app.py", "loads", "http_param")
        self.app.submit(
            run_id,
            vc["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": vc["task_id"],
                "attempt_id": vc["attempt_id"],
                "kind": "verify",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [
                    {
                        "schema_version": "2.1",
                        "finding_id": "F-HOP1",
                        "candidate_refs": ["cand-h1"],
                        "fingerprint": {
                            "algo": "sha256",
                            "digest": fp,
                            "issue_id": "deserialization",
                            "normalized_sink_path": "app.py",
                            "normalized_sink_symbol": "loads",
                            "source_kind": "http_param",
                        },
                        "verdict": "confirmed",
                        "evidence_level": "E2",
                        "title": "Pickle RCE",
                        "issue": "deserialization",
                        "languages": ["Python"],
                        "source": {"path": "app.py", "line": 3, "symbol": "load_user_blob", "kind": "http_param"},
                        "sink": {"path": "app.py", "line": 4, "symbol": "loads", "kind": "pickle"},
                        "steps": [
                            {"path": "app.py", "line": 3, "role": "source", "note": "1"},
                            {"path": "app.py", "line": 3, "role": "hop", "note": "2"},
                            {"path": "app.py", "line": 4, "role": "hop", "note": "3"},
                            {"path": "app.py", "line": 4, "role": "sink", "note": "4"},
                        ],
                        "anchors": [{"snapshot_id": prep["snapshot_id"], "path": "app.py", "line_start": 3, "line_end": 4, "file_sha256": f_sha, "symbol": "loads"}],
                        "remediation": {"change": "use json", "regression_test": "test"},
                        "rating": {
                            "schema_version": "2.1",
                            "impact": 4,
                            "exploitability": 4,
                            "factor_reasons": {"impact_why": "rce", "exploitability_why": "direct"},
                            "calculated_severity": "Critical",
                            "calculated_urgency": "P0",
                            "final_severity": "Critical",
                            "final_urgency": "P0",
                        },
                        "provenance": {"hunt_tasks": [recon_c["task_id"]], "verify_tasks": [vc["task_id"]], "verify_attempt_id": vc["attempt_id"]},
                    }
                ],
                "overflow": [],
            },
            run_dir=run_dir,
        )
        with get_db_connection(run_dir / "events.db") as conn:
            f_row = conn.execute("SELECT verdict, evidence_level FROM findings WHERE finding_id = 'F-HOP1'").fetchone()
            gap_row = conn.execute("SELECT event_type, payload_json FROM events WHERE run_id = ? AND event_type = 'analysis_gap_recorded'", (run_id,)).fetchall()
        self.assertEqual((f_row["verdict"], f_row["evidence_level"]), ("needs_validation", "E1"))
        self.assertTrue(any("soft_cap_truncated" in r["payload_json"] for r in gap_row))

    def test_write_validation_log_rejects_unregistered_extra_fields(self):
        from auditkit.contracts.errors import ValidationRejected
        from auditkit.contracts.schema_validator import write_validation_log

        p = self.tmp / "val.json"
        write_validation_log(
            p,
            task_id="t1",
            attempt_id="a1",
            raw_payload={"bad": True},
            violations=[],
            extra={"rejection_count": 1, "repair_rounds_used": 0, "max_repair_rounds": 2, "requeued": False, "dry_run": False},
        )
        self.assertTrue(p.is_file())
        with self.assertRaises(ValidationRejected):
            write_validation_log(
                self.tmp / "val_bad.json",
                task_id="t1",
                attempt_id="a1",
                raw_payload={},
                violations=[],
                extra={"rogue_field": 123},
            )

    def test_g1_blocks_complete_when_context_supplied_intervals_miss_planned_unit(self):
        target = self.tmp / "src_g1ctx"
        run_dir = self.tmp / "run_g1ctx"
        target.mkdir()
        (target / "a.py").write_text(VULN_PY, encoding="utf-8")
        (target / "b.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]
        self.app.run(run_dir, run_id=run_id, host="session")

        while True:
            offers = self.app.next(run_id, run_dir, batch_size=5)
            if not offers:
                break
            for c in offers:
                cov = []
                if c["kind"] == "hunt":
                    # Report context_supplied ONLY for a.py, omitting b.py lines
                    cov = [{
                        "schema_version": "2.1",
                        "snapshot_id": prep["snapshot_id"],
                        "unit_id": "u1",
                        "dimension": "context_supplied",
                        "ranges": [{"path": "a.py", "line_start": 1, "line_end": 4}],
                    }]
                self.app.submit(
                    run_id,
                    c["attempt_id"],
                    {
                        "schema_version": "2.1",
                        "task_id": c["task_id"],
                        "attempt_id": c["attempt_id"],
                        "kind": c["kind"],
                        "cards_cited": ["other:unit-test"],
                        "coverage": cov,
                        "records": [],
                        "overflow": [],
                    },
                    run_dir=run_dir,
                )

        # Simulate a unit whose b.py range never actually got supplied in context_supplied
        # (e.g. packet lost/partial without recording an explicit gap event): G1 must block complete.
        with get_db_connection(run_dir / "events.db") as conn:
            conn.execute(
                "DELETE FROM coverage_intervals WHERE run_id = ? AND dimension = 'context_supplied' AND path = 'b.py'",
                (run_id,),
            )
            conn.commit()

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertEqual(fin["gates"]["G1"], "fail")

    def test_session_rejects_enable_s4_and_ready_drift_transitions_to_corrupt(self):
        target = self.tmp / "target-s4-drift"
        target.mkdir(parents=True)
        (target / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        run_dir = self.tmp / "run-s4-drift"
        cfg = _make_config(target, run_dir)
        cfg["context_window_tokens"] = 200000
        prep = self.app.prepare(str(target), str(run_dir), cfg)
        run_id = prep["run_id"]

        # Scaled PacketBuilder reflects configured context_window_tokens (40k*4 + 16k = 176k)
        self.assertEqual(self.app._packet_builder_for_run(run_dir).max_chars, 176000)

        # --enable-s4 with host="session" must fail closed rather than silently ignoring S4.
        with self.assertRaises(InvalidInputError):
            self.app.run(str(run_dir), run_id=run_id, host="session", enable_s4=True)

        # Tamper with frozen snapshot while run is still in `ready` state -> `ready -> corrupt`.
        snap_file = run_dir / "snapshot" / "app.py"
        os.chmod(snap_file, 0o644)
        snap_file.write_text("def f():\n    return 999\n", encoding="utf-8")
        with self.assertRaises(LedgerCorruptError):
            self.app.run(str(run_dir), run_id=run_id, host="session")
        self.assertEqual(self.app.status(run_id, run_dir)["state"], "corrupt")

    def test_usage_record_passthrough_of_verified_host_fields(self):
        """SDR21-012 artifact side (2026-12-11 external review fix): the nine
        host-verified fields survive build_usage into the usage.json record
        when the envelope carries them -- the ledger usage_records COLUMN
        stays slim by design, but the artifact must not silently drop them."""
        envelope = {
            "availability": "exact",
            "value": 12360,
            "input_tokens": 12346,
            "output_tokens": 14,
            "cost_usd": 0.049664,
            "context_window_tokens": 1000000,
            "max_output_tokens": 128000,
            "cache_read_input_tokens": 4096,
            "cache_creation_input_tokens": 512,
            "model": "claude-opus-5-5",
            "subagent_spawned": 2,
            "subagent_completed": 2,
            "subagent_failed": 0,
        }
        record = self.app.build_usage(envelope, "att-1")
        self.assertEqual(record["cost_usd"], 0.049664)
        self.assertEqual(record["context_window_tokens"], 1000000)
        self.assertEqual(record["max_output_tokens"], 128000)
        self.assertEqual(record["model"], "claude-opus-5-5")
        self.assertEqual(record["cache_read_input_tokens"], 4096)
        self.assertEqual(record["cache_creation_input_tokens"], 512)
        self.assertEqual(record["subagent_spawned"], 2)
        self.assertEqual(record["subagent_completed"], 2)
        self.assertEqual(record["subagent_failed"], 0)
        # Absence stays absence: a plain token-only envelope grows none of them.
        bare = self.app.build_usage({"availability": "exact", "value": 20, "input_tokens": 15, "output_tokens": 5}, "att-2")
        for key in ("cost_usd", "model", "context_window_tokens", "subagent_spawned"):
            self.assertNotIn(key, bare)

    def test_manifest_width_keys_feed_continuation_packer(self):
        """Regression (2026-12-11 external review): the collector stores byte
        size under ``bytes`` (snapshot_manifest $defs/snapshot_file), but the
        continuation packer read ``size_bytes`` -- every width lookup missed
        and packing degraded to its constant chars-per-line fallback."""
        from auditkit.analysis.packets import split_ranges_by_manifest_width

        ranges = [
            {"path": "big.py", "line_start": 1, "line_end": 100},
            {"path": "big.py", "line_start": 101, "line_end": 200},
        ]
        # Manifest entry in the SCHEMA's key vocabulary: 1,000,000 bytes over
        # 100 lines -> ~10008 chars/line (huge lines), NOT the 88 fallback.
        manifest = [{"path": "big.py", "bytes": 1000000, "line_count": 100}]
        batches, omitted = split_ranges_by_manifest_width(
            ranges, manifest, max_chunk_chars=20000
        )
        self.assertEqual(omitted, 0)
        self.assertGreaterEqual(len(batches), 2)
        self.assertGreater(batches[0]["estimated_chars"], 100000)

        # Same ranges WITHOUT the manifest fall back to the constant width.
        batches_fb, _ = split_ranges_by_manifest_width(ranges, None, max_chunk_chars=20000)
        self.assertLess(batches_fb[0]["estimated_chars"], 20000)

    def test_collect_final_candidates_reads_analysis_gap_recorded_and_history_v21(self):
        from auditkit.app import dossier_ops
        from auditkit.ledger.artifacts import ArtifactManager
        from auditkit.ledger.event_store import EventStore
        from auditkit.ledger.task_queue import TaskQueue

        target = self.tmp / "src_dedup_ops"
        run_dir = self.tmp / "run_dedup_ops"
        target.mkdir()
        (target / "a.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]
        self.app.activate(run_id, run_dir)
        with get_db_connection(run_dir / "events.db") as conn:
            store = EventStore(conn)
            store.append_event(
                run_id,
                "analysis_gap_recorded",
                {
                    "gap_kind": "candidate_deduplicated",
                    "reason": "exact duplicate merged",
                    "representative_id": "cand-rep",
                    "merged_candidate_id": "cand-dup",
                    "confirmed_by": "pipeline:exact-duplicate",
                },
            )
            TaskQueue(conn).enqueue(
                run_id,
                "verify:cand-rep",
                "verify",
                {
                    "schema_version": "2.1",
                    "task_kind": "verify",
                    "role": "verify",
                    "verify_task_id": "verify:cand-rep",
                    "candidate_id": "cand-rep",
                    "snapshot_id": prep["snapshot_id"],
                    "output_contract": "verify-output-v1",
                    "requires_new_attempt": True,
                    "input": {"candidate": {"candidate_id": "cand-rep", "issue": "sqli"}},
                },
            )
            cands = dossier_ops.collect_final_candidates(conn, run_id)
            self.assertEqual(len(cands), 1)
            self.assertEqual(len(cands[0]["dedup_records"]), 1)
            self.assertEqual(cands[0]["dedup_records"][0]["merged_candidate_id"], "cand-dup")

            finding = {
                "schema_version": "2.1",
                "finding_id": "F-HIST-1",
                "verdict": "unverified",
                "evidence_level": "E1",
            }
            store.append_event(
                run_id,
                "finding_adjudicated",
                {
                    "finding_id": "F-HIST-1",
                    "verdict": "unverified",
                    "evidence_level": "E1",
                    "fingerprint_digest": "b" * 64,
                    "finding": finding,
                },
            )
            events = store.get_events(run_id)
            dossier_ops.publish_dossier_records(
                ArtifactManager(run_dir, conn),
                run_id,
                [finding],
                events,
                candidate_pool_kind="candidate_pool",
                finding_record_kind="finding_record",
                finding_history_kind="finding_history",
                transition_event_types=("finding_adjudicated", "rating_adjusted"),
            )
        hist = json.loads((run_dir / "findings" / "F-HIST-1" / "history.json").read_text(encoding="utf-8"))
        self.assertEqual(hist["schema_version"], "2.1")

    def test_codex_adapter_preserves_full_jsonl_envelope_for_usage(self):
        from unittest import mock
        from auditkit.hosts.codex_adapter import CodexDriverAdapter

        stdout_jsonl = "\n".join([
            json.dumps({
                "type": "turn.completed",
                "modelUsage": {"gpt-5-codex": {"canonicalModel": "gpt-5-codex", "contextWindow": 128000, "maxOutputTokens": 16384}},
                "usage": {"input_tokens": 120, "output_tokens": 30, "cache_read_input_tokens": 40},
                "subagent_stats": {"spawned": 1, "completed": 1, "failed": 0},
            }),
            json.dumps({"result": json.dumps({"ok": True})}),
        ])
        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = (stdout_jsonl, "")
        adapter = CodexDriverAdapter(use_json_events=True)
        with mock.patch("subprocess.Popen", return_value=fake_proc):
            parsed, usage = adapter.execute_worker("prompt", attempt_id="att-codex-env")
        self.assertEqual(parsed, {"ok": True})
        self.assertIsNotNone(usage)
        self.assertEqual(usage["model"], "gpt-5-codex")
        self.assertEqual(usage["context_window_tokens"], 128000)
        self.assertEqual(usage["max_output_tokens"], 16384)
        self.assertEqual(usage["cache_read_input_tokens"], 40)
        self.assertEqual(usage["subagent_spawned"], 1)

    def test_cede_via_control_inbox_records_cede_rejected_when_backlog_open(self):
        from auditkit.ledger.locks import ControlInbox
        from auditkit.ledger.locks import RunLock

        target = self.tmp / "src_cede_inbox"
        run_dir = self.tmp / "run_cede_inbox"
        target.mkdir()
        (target / "a.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]
        long_lock = RunLock(run_dir, lock_kind="long", command="run")
        long_lock.acquire()
        try:
            res = self.app.resume(run_id, run_dir, cede_verify=1)
            self.assertTrue(res.get("queued_to_inbox"))
        finally:
            long_lock.release()
        self.app._consume_control_inbox(run_dir, run_id)
        with get_db_connection(run_dir / "events.db") as conn:
            evs = [
                json.loads(r["payload_json"])
                for r in conn.execute(
                    "SELECT payload_json FROM events WHERE run_id = ? AND event_type = 'budget_adjusted'",
                    (run_id,),
                ).fetchall()
            ]
        self.assertTrue(any(e.get("operation") == "cede_rejected" for e in evs), evs)
        self.assertEqual(ControlInbox(run_dir).pending(), [])


if __name__ == "__main__":
    unittest.main()
