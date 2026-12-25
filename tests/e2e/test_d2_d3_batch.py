"""RUN-LESSONS batch 3-A (2026-12-15): D3b complete-with-residual + D2-A half-chain stratification.

D3b: the ACTIONABLE coverage book is the single-predicate unmet set (the same
computation `resume --patch-holes` consumes). Event-level counters — skipped
declarations, uncovered-tail overflow, strong-signal unexamined categories,
quarantine `coverage_gap` entries — have no in-run consumer; blocking
`complete` forever on them made three real converged runs permanently
incomplete. They are now DISCLOSED residuals (gate message + finalize receipt
`complete_residual` + report first screen), and G1-1 gains the D3a-style live
condition: an incomplete unit with a drained queue is an accounted residual.

D2-A: the unconnected half-chain count is stratified by record kind
(frontier vs sink_probe) on the report first screen — sink_probe records
carry sink-probe evidence and are the follow-up candidates for batch 3-B.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.analysis.verifier import Verifier
from auditkit.app.service import AuditAppService
from auditkit.contracts.gates import GateEngine
from auditkit.ledger.db import get_db_connection

from tests.e2e.test_pipeline_closure import FIXTURES_APP, SKILL_DIR


def _gap_event(gap_kind, **extra):
    payload = {"gap_kind": gap_kind, "reason": f"synthetic {gap_kind}"}
    payload.update(extra)
    return {"event_type": "analysis_gap_recorded", "payload": payload}


class TestG1ResidualBooks(unittest.TestCase):
    """Direct gate semantics: unmet is the only actionable blocker."""

    def _g1(self, ctx):
        res = GateEngine().evaluate("run-g1-test", "G1", ctx)
        by_id = {c.check_id: c for c in res.checks}
        return res, by_id

    def test_g1_2_passes_disclosing_structural_residual(self):
        res, by_id = self._g1({
            "revision": 1,
            "total_units": 10,
            "completed_units": 10,
            "unmet_context_units": [],
            "unresolved_skipped_ranges": [{"r": i} for i in range(38)],
            "overflow_holes": [{"o": i} for i in range(911)],
            "overflow_bookkeeping": 213,
            "unexamined_blockers": [{"u": i} for i in range(300)],
            "declared_scope_categories": 1390,
        })
        check = by_id["G1-2"]
        self.assertEqual(check.status, "pass")
        self.assertIn("unmet_context_units=0", check.message)
        for token in ("skipped_ranges=38", "uncovered_tail_overflow=911",
                      "unexamined_blockers=300"):
            self.assertIn(token, check.message)

    def test_g1_2_fails_on_actionable_unmet_book(self):
        res, by_id = self._g1({
            "revision": 1,
            "total_units": 2,
            "completed_units": 2,
            "unmet_context_units": ["unit-1"],
            "unresolved_skipped_ranges": [],
            "overflow_holes": [],
            "unexamined_blockers": [],
            "declared_scope_categories": 0,
        })
        check = by_id["G1-2"]
        self.assertEqual(check.status, "fail")
        self.assertIn("unmet_context_units=1", check.message)
        self.assertIn("patch-holes", check.message)

    def test_g1_1_residual_pass_only_when_queue_drained(self):
        base = {"revision": 1, "unmet_context_units": []}
        res, by_id = self._g1({**base, "total_units": 5, "completed_units": 4,
                               "queue_drained": True})
        self.assertEqual(by_id["G1-1"].status, "pass")
        self.assertIn("Residual-pass", by_id["G1-1"].message)

        res, by_id = self._g1({**base, "total_units": 5, "completed_units": 4})
        self.assertEqual(by_id["G1-1"].status, "fail")
        self.assertIn("4/5", by_id["G1-1"].message)


class _FinalizeHelperMixin:
    """Minimal drained-run helpers (same pattern as tests/ledger/test_service_finalize)."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.app = AuditAppService(SKILL_DIR)
        self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)

    def _prepared_run(self):
        run_dir = Path(self.temp_dir) / "run"
        target = Path(self.temp_dir) / "target"
        shutil.copytree(FIXTURES_APP, target)
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(run_dir),
            "report_language": "zh",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 20, "bucket_2_verify": 20,
                        "bucket_3_escalate": 0},
            "safety_acceptance": {"allow_unverified_execution": False,
                                  "allow_unverified_network": False,
                                  "allow_unverified_write": False,
                                  "user_approved": True},
        }
        prep = self.app.prepare(target, run_dir, config)
        self.app.activate(prep["run_id"], run_dir)
        return prep["run_id"], run_dir

    def _task_result(self, claim):
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": claim["kind"],
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    def _drain(self, run_id, run_dir):
        submitted = []
        while True:
            claims = self.app.next(run_id, run_dir, batch_size=20)
            if not claims:
                break
            for claim in claims:
                usage = {
                    "schema_version": "2.1",
                    "attempt_id": claim["attempt_id"],
                    "dimension": "tasks",
                    "availability": "exact",
                    "value": 1,
                    "unit": "tasks",
                    "source": "host_cli_report",
                }
                self.app.submit(
                    run_id, claim["attempt_id"], self._task_result(claim),
                    run_dir=run_dir, usage=usage,
                )
                submitted.append(claim)
        self.assertTrue(submitted)
        return submitted


class TestFinalizeCompleteWithResidual(_FinalizeHelperMixin, unittest.TestCase):
    """A drained run whose only gaps are structural discloses them and
    finalizes complete — the events stay in the accounting trail."""

    def _confirmed_finding(self, submitted):
        # Paths are relative to the copied FIXTURES_APP target root (the
        # snapshot manifest keys them without the pyapp/ prefix).
        return Verifier().create_finding_from_candidate(
            {
                "schema_version": "2.1",
                "candidate_id": "cand-01",
                "issue": "py-01",
                "source": {"path": "handlers/upload.py", "line": 6, "symbol": "handle_upload", "kind": "param", "control": "c"},
                "sink": {"path": "storage/state.py", "line": 6, "symbol": "restore_state", "kind": "deserialization", "effect": "e"},
                "steps": [
                    {"path": "handlers/upload.py", "line": 6, "role": "source", "note": "n1"},
                    {"path": "storage/state.py", "line": 6, "role": "sink", "note": "n2"},
                ],
                "guard_analysis": "none",
                "impact_claim": "RCE",
                "open_questions": [],
                "provenance": {"hunt_tasks": [submitted[0]["task_id"]]},
            },
            "confirmed", "t-verify-1",
            impact=4, exploitability=4,
            impact_why="RCE", exploitability_why="unauthenticated",
            verify_attempt_id="att-verify-1",
        )

    def test_structural_residual_finalizes_complete_with_disclosure(self):
        run_id, run_dir = self._prepared_run()
        submitted = self._drain(run_id, run_dir)

        conn = get_db_connection(run_dir / "events.db")
        try:
            from auditkit.ledger.event_store import EventStore

            store = EventStore(conn)
            for payload in (
                _gap_event("skipped_ranges", ranges=[{"path": "a.py", "start": 1, "end": 2}])["payload"],
                _gap_event("hunter_overflow", disposition="uncovered_tail")["payload"],
                _gap_event("hunter_overflow", disposition="uncovered_tail")["payload"],
                _gap_event("packet_overflow", disposition="uncovered_tail")["payload"],
                _gap_event("unexamined_categories", strong_signal=True,
                           reason="auth code declared out of scope")["payload"],
                _gap_event("unexamined_categories", reason="ordinary scope note")["payload"],
                _gap_event("coverage_gap", error_code="HOST_FAILURE",
                           reason="task quarantined (HOST_FAILURE)")["payload"],
            ):
                store.append_event(run_id, "analysis_gap_recorded", payload)
        finally:
            conn.close()

        finding = self._confirmed_finding(submitted)
        finding["second_opinion"] = {
            "schema_version": "2.1",
            "resolution": "corroborated",
            "primary": {"verdict": "confirmed"},
            "secondary": {"verdict": "confirmed"},
        }
        fin = self.app.finalize(run_id, run_dir, findings=[finding])
        self.assertEqual(fin["final_state"], "complete", fin["incomplete_reasons"])
        self.assertEqual(fin["incomplete_reasons"], [])
        self.assertNotIn("coverage_gaps_present", fin["incomplete_reasons"])

        # Residual disclosure: same counts the G1-2 pass message named.
        residual = fin.get("complete_residual")
        self.assertIsNotNone(residual)
        self.assertEqual(residual["uncovered_tail_overflow"], 3)
        self.assertEqual(residual["strong_signal_unexamined"], 1)
        self.assertEqual(residual["unresolved_skipped_ranges"], 1)
        self.assertIn("complete-with-residual", residual["note"])

        # The events stay in the accounting trail (append-only honesty).
        kinds = {g.get("gap_kind") for g in fin["coverage_gaps"]}
        self.assertTrue({"skipped_ranges", "hunter_overflow",
                         "coverage_gap"}.issubset(kinds))

        # First screen carries the same disclosure (zh report).
        report = (run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("complete（含残差披露）", report)
        self.assertIn("uncovered_tail_overflow=3", report)
        self.assertIn("strong_signal_unexamined=1", report)

    def test_actionable_unmet_book_still_blocks_complete(self):
        # The direct gate test covers unmet blocking; here the live G1-1
        # condition: pending work means an incomplete unit FAILS. The
        # claimed attempts are failed (retryable, back to pending) so the
        # leases release but the queue stays undrained.
        from auditkit.ledger.task_queue import TaskQueue

        run_id, run_dir = self._prepared_run()
        claims = self.app.next(run_id, run_dir, batch_size=20)
        self.assertTrue(claims)  # queue NOT drained
        conn = get_db_connection(run_dir / "events.db")
        try:
            for claim in claims:
                TaskQueue(conn).fail_attempt(
                    claim["attempt_id"], "HOST_FAILURE", "requeue",
                    retryable=True,
                )
        finally:
            conn.close()
        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertTrue(any("gate_failed" in r or "unprocessed_units" in r
                            for r in fin["incomplete_reasons"]))


class TestFirstScreenHalfChainSplit(_FinalizeHelperMixin, unittest.TestCase):
    """D2-A: the first-screen half-chain count stratifies frontier vs sink_probe."""

    def test_half_chain_line_stratifies_record_kinds(self):
        from auditkit.reporting.generator import ReportGenerator
        from auditkit.ledger.artifacts import ArtifactManager
        from auditkit.ledger.db import init_database
        from tests.reporting.test_reporting import (
            sample_cost_metrics,
            sample_coverage_summary,
            sample_findings,
        )

        init_database(Path(self.temp_dir) / "events.db")
        conn = get_db_connection(Path(self.temp_dir) / "events.db")
        self.addCleanup(conn.close)
        run_id = "run-halfchain-split"
        conn.execute(
            "INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at) "
            "VALUES (?, 'snp-01', 'finalizing', '1.0', '0.1.0', '1.0', 'cfg', 1, '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')",
            (run_id,),
        )
        conn.commit()
        art = ArtifactManager(self.temp_dir, conn)
        gen = ReportGenerator(run_id, "snp-01", "complete", art, report_language="en")

        half_events = (
            {"event_type": "analysis_gap_recorded", "payload": {
                "gap_kind": "unpaired_half_chain", "record_kind": "frontier",
                "record_id": "FRONT-1", "reason": "r1"}},
            {"event_type": "analysis_gap_recorded", "payload": {
                "gap_kind": "unpaired_half_chain", "record_kind": "sink_probe",
                "record_id": "SP-1", "reason": "r2"}},
            {"event_type": "analysis_gap_recorded", "payload": {
                "gap_kind": "unpaired_half_chain", "record_kind": "sink_probe",
                "record_id": "SP-2", "reason": "r3"}},
        )
        coverage = dict(sample_coverage_summary())
        coverage["complete_residual"] = {
            "uncovered_tail_overflow": 5,
            "strong_signal_unexamined": 2,
            "unresolved_skipped_ranges": 1,
            "note": "complete-with-residual",
        }
        gen.generate_all(
            sample_findings(), coverage, sample_cost_metrics(),
            list(half_events),
        )
        report = (Path(self.temp_dir) / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Complete (with residual disclosure)", report)
        self.assertIn("uncovered_tail_overflow=5", report)
        self.assertIn("frontier=1", report)
        self.assertIn("sink_probe=2", report)


class TestD2BBoundedFollowups(_FinalizeHelperMixin, unittest.TestCase):
    """D2-B: bounded depth-1 followups for overflow and unpaired sink_probe (D3b residual kept)."""

    def _drain_recon_and_get_hunt(self, run_id, run_dir):
        claims = self.app.next(run_id, run_dir, batch_size=5)
        recon = next(c for c in claims if c["kind"] == "recon")
        self.app.submit(
            run_id,
            recon["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": recon["task_id"],
                "attempt_id": recon["attempt_id"],
                "kind": "recon",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [],
                "overflow": [],
            },
            run_dir=run_dir,
        )
        hunts = [c for c in claims if c["kind"] == "hunt"]
        if hunts:
            return hunts[0]
        claims = self.app.next(run_id, run_dir, batch_size=5)
        return next(c for c in claims if c["kind"] == "hunt")

    def _count_tasks(self, run_dir, prefix):
        conn = get_db_connection(run_dir / "events.db")
        try:
            return int(
                conn.execute(
                    "SELECT count(*) AS cnt FROM tasks WHERE task_key LIKE ?",
                    (f"{prefix}%",),
                ).fetchone()["cnt"]
            )
        finally:
            conn.close()

    def test_overflow_followup_is_bounded_depth_1_and_keeps_f8(self):
        run_id, run_dir = self._prepared_run()
        hunt = self._drain_recon_and_get_hunt(run_id, run_dir)
        self.app.submit(
            run_id,
            hunt["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": hunt["task_id"],
                "attempt_id": hunt["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [],
                "overflow": [
                    {
                        "dimension": "candidate",
                        "estimated_count": 3,
                        "disposition": "queued_followup",
                        "reason": "cap reached in worker",
                    }
                ],
            },
            run_dir=run_dir,
        )
        self.assertEqual(self._count_tasks(run_dir, "overflow-followup:"), 1)
        # Worker self-reported disposition is still stripped on hunter_overflow (F8).
        conn = get_db_connection(run_dir / "events.db")
        try:
            import json

            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'analysis_gap_recorded'"
            ).fetchall()
            payloads = [json.loads(r["payload_json"]) for r in rows]
        finally:
            conn.close()
        ho = [p for p in payloads if p.get("gap_kind") == "hunter_overflow"]
        self.assertTrue(ho)
        self.assertNotIn("disposition", ho[0])
        enq = [p for p in payloads if p.get("gap_kind") == "overflow_followup_enqueued"]
        self.assertEqual(len(enq), 1)
        self.assertEqual(enq[0]["disposition"], "queued_followup")

        # Claim the followup and submit another overflow: depth-1 cap forbids recursion.
        claims = self.app.next(run_id, run_dir, batch_size=10)
        f_claim = next(c for c in claims if c["task_id"] == enq[0]["followup_task_id"])
        self.app.submit(
            run_id,
            f_claim["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": f_claim["task_id"],
                "attempt_id": f_claim["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [],
                "overflow": [{"dimension": "candidate", "estimated_count": 1, "reason": "again"}],
            },
            run_dir=run_dir,
        )
        self.assertEqual(self._count_tasks(run_dir, "overflow-followup:"), 1)

    def test_unpaired_sink_probe_enqueues_bounded_caller_followup(self):
        import json
        from tests.e2e.test_pipeline_closure import probe_record

        run_id, run_dir = self._prepared_run()
        mf = json.loads((run_dir / "snapshot" / "manifest.json").read_text(encoding="utf-8"))
        sample_path = mf["files"][0]["path"]
        hunt = self._drain_recon_and_get_hunt(run_id, run_dir)
        self.app.submit(
            run_id,
            hunt["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": hunt["task_id"],
                "attempt_id": hunt["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [probe_record(hunt["task_id"], "probe-d2b-1", path=sample_path)],
                "overflow": [],
            },
            run_dir=run_dir,
        )
        self.assertEqual(self._count_tasks(run_dir, "sink-probe:"), 1)
        conn = get_db_connection(run_dir / "events.db")
        try:
            sp_tid = str(
                conn.execute(
                    "SELECT task_id FROM tasks WHERE task_key = 'sink-probe:probe-d2b-1'"
                ).fetchone()["task_id"]
            )
        finally:
            conn.close()
        # Claim followup and emit another sink_probe: depth-1 cap forbids recursion.
        claims = self.app.next(run_id, run_dir, batch_size=10)
        sp_claim = next(c for c in claims if c["task_id"] == sp_tid)
        self.app.submit(
            run_id,
            sp_claim["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": sp_claim["task_id"],
                "attempt_id": sp_claim["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [probe_record(sp_claim["task_id"], "probe-d2b-2", path=sample_path)],
                "overflow": [],
            },
            run_dir=run_dir,
        )
        self.assertEqual(self._count_tasks(run_dir, "sink-probe:"), 1)

    def test_overflow_followup_cap_discloses_uncovered_tail(self):
        import json

        run_id, run_dir = self._prepared_run()
        hunt = self._drain_recon_and_get_hunt(run_id, run_dir)
        conn = get_db_connection(run_dir / "events.db")
        try:
            for i in range(16):
                conn.execute(
                    "INSERT INTO tasks (task_id, run_id, task_key, kind, bucket_id, state, priority, generation, spec_digest, spec_json) "
                    "VALUES (?, ?, ?, 'hunt', 'bucket_1_hunt', 'done', 10.0, 0, 'd', '{}')",
                    (f"task-cap-{i}", run_id, f"overflow-followup:old-{i}"),
                )
            conn.commit()
        finally:
            conn.close()
        self.app.submit(
            run_id,
            hunt["attempt_id"],
            {
                "schema_version": "2.1",
                "task_id": hunt["task_id"],
                "attempt_id": hunt["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [],
                "overflow": [{"dimension": "candidate", "estimated_count": 2, "reason": "cap test"}],
            },
            run_dir=run_dir,
        )
        self.assertEqual(self._count_tasks(run_dir, "overflow-followup:"), 16)
        conn = get_db_connection(run_dir / "events.db")
        try:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'analysis_gap_recorded'"
            ).fetchall()
            payloads = [json.loads(r["payload_json"]) for r in rows]
        finally:
            conn.close()
        capped = [
            p for p in payloads
            if p.get("gap_kind") == "packet_overflow" and p.get("disposition") == "uncovered_tail"
        ]
        self.assertTrue(capped)


if __name__ == "__main__":
    unittest.main()
