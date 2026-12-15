"""Service-level tests for finalize gates, corrupt runs, stop sequence, and retries.

Implements coverage for DSR-076 (real gate inputs, corrupt defense, incomplete
terminal state), DSR-066 (stop sequence / budget exhaustion), and DSR-065
(retry consumption through the application service).
"""

import contextlib
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.analysis.verifier import Verifier
from auditkit.app.service import AuditAppService
from auditkit.contracts.errors import CorruptRunError, InvalidStateError
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.db import get_db_connection
from auditkit.ledger.task_queue import TaskQueue

FIXTURES_DIR = Path("/root/polyglot-audit/tests/fixtures")
SKILL_DIR = Path("/root/polyglot-audit/skill")


class TestServiceFinalize(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def _make_config(self, fixture: str, limit: int = 20) -> dict:
        run_dir = Path(self.temp_dir) / f"run_{fixture}_{limit}"
        return {
            "schema_version": "2.1",
            "target": str(FIXTURES_DIR / fixture),
            "run_dir": str(run_dir),
            "report_language": "zh",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": limit,
                "bucket_2_verify": limit,
                "bucket_3_escalate": 0,
            },
            "safety_acceptance": {"allow_unverified_execution": False,
                                  "allow_unverified_network": False,
                                  "allow_unverified_write": False,
                                  "user_approved": True},
        }

    def _prepared_run(self, fixture: str = "pyapp", limit: int = 20, autosize: bool = True):
        config = self._make_config(fixture, limit)
        prep = self.app.prepare(config["target"], config["run_dir"], config)
        self.app.activate(prep["run_id"], config["run_dir"])
        self._active_run_id = prep["run_id"]
        self._active_run_dir = Path(config["run_dir"])
        return prep, config

    def _recon_result(self, claim: dict) -> dict:
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": "recon",
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    def _empty_hunt_result(self, claim: dict) -> dict:
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": "hunt",
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    def _drain_all(self, snapshot_id: str = "", usage_value: int = 0):
        """Claim and submit every queued task until the queue is drained.

        Required by the SR-012/026 terminal-state semantics: finalize demands
        the plan scope (recon + every hunt, plus any verify fan-out) to be
        fully processed, so 'complete' fixtures must not leave queued work.
        """
        submitted = []
        while True:
            claims = self.app.next(
                self._active_run_id, self._active_run_dir, batch_size=20
            )
            if not claims:
                break
            for claim in claims:
                if claim.get("kind") == "recon":
                    result = self._recon_result(claim)
                else:
                    result = self._empty_hunt_result(claim)
                usage = None
                if usage_value:
                    usage = {
                        "schema_version": "2.1",
                        "attempt_id": claim["attempt_id"],
                        "dimension": "tasks",
                        "availability": "exact",
                        "value": usage_value,
                        "unit": "tasks",
                        "source": "host_cli_report",
                    }
                self.app.submit(
                    self._active_run_id,
                    claim["attempt_id"],
                    result,
                    run_dir=self._active_run_dir,
                    usage=usage,
                )
                submitted.append(claim)
        return submitted

    def _hunt_result(self, claim: dict, snapshot_id: str) -> dict:
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": claim.get("kind") or "hunt",
            "coverage": [],
            "records": [{
                "schema_version": "2.1",
                "candidate_id": "cand-01",
                "issue": "py-01",
                "source": {"path": "caller.py", "line": 8, "symbol": "s", "kind": "param", "control": "c"},
                "sink": {"path": "callee.c", "line": 10, "symbol": "t", "kind": "deserialization", "effect": "e"},
                "steps": [
                    {"path": "caller.py", "line": 8, "role": "source", "note": "n1"},
                    {"path": "callee.c", "line": 10, "role": "sink", "note": "n2"},
                ],
                "guard_analysis": "none",
                "impact_claim": "RCE",
                "open_questions": [],
                "provenance": {"hunt_tasks": [claim["task_id"]]},
            }],
            "overflow": [],
        }

    # ------------------------------------------------------------------
    # DSR-076: corrupt run must never produce a report or forged terminal state
    # ------------------------------------------------------------------
    def test_finalize_corrupt_run_rejected_and_marked_corrupt(self):
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            mgr = ArtifactManager(run_dir, conn)
            mgr.publish_artifact(run_id, "report", "report/notes.md", b"integrity check me")
            # Tamper with the published artifact
            (run_dir / "report" / "notes.md").write_bytes(b"tampered")

        with self.assertRaises(CorruptRunError):
            self.app.finalize(run_id, run_dir)

        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            state = conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()["state"]
        self.assertEqual(state, "corrupt")
        # No report was produced
        self.assertFalse((run_dir / "report" / "REPORT.md").exists())

        # Terminal corrupt state refuses finalize
        with self.assertRaises(InvalidStateError):
            self.app.finalize(run_id, run_dir)

    # ------------------------------------------------------------------
    # DSR-076: incomplete terminal states from real gate data
    # ------------------------------------------------------------------
    def test_finalize_incomplete_when_result_lost(self):
        """A dispatched task whose lease expired without submission is a lost result."""
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.next(run_id, run_dir, batch_size=5)

        # Expire the held lease without submitting, so the result is lost
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            conn.execute("UPDATE attempts SET expires_at = '2000-01-01T00:00:00+00:00'")

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertIn("G2", ",".join(fin["incomplete_reasons"]))
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            state = conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()["state"]
        self.assertEqual(state, "incomplete")

    def test_finalize_incomplete_on_budget_exhaustion(self):
        """Budget exhaustion is recorded and forces an incomplete run (DSR-066)."""
        # boundary fixture has 2 units; a limit of 1 exhausts bucket_1_hunt
        prep, config = self._prepared_run(fixture="boundary", limit=1, autosize=False)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        claims = self.app.next(run_id, run_dir, batch_size=1)
        self.assertEqual(len(claims), 1)
        self.app.submit(
            run_id,
            claims[0]["attempt_id"],
            self._recon_result(claims[0])
            if claims[0].get("kind") == "recon"
            else self._empty_hunt_result(claims[0]),
            run_dir=run_dir,
        )

        # Second dispatch attempt hits the exhausted budget: nothing granted
        claims2 = self.app.next(run_id, run_dir, batch_size=1)
        self.assertEqual(claims2, [])

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertTrue(any("budget_exhausted" in r for r in fin["incomplete_reasons"]))

    def test_finalize_incomplete_after_quarantine(self):
        """Quarantined tasks are coverage gaps: disclosed in the trail, and the
        run stays incomplete because the quarantined ranges are in the
        actionable unmet book (RUN-LESSONS D3b single-predicate semantics —
        the old duplicate event-level `coverage_gaps_present` reason is gone,
        the blocking job belongs to G1/unmet)."""
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        claim = self.app.next(run_id, run_dir, batch_size=1)[0]

        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            TaskQueue(conn).fail_attempt(
                claim["attempt_id"],
                "HOST_FAILURE",
                "host blew up",
                retryable=True,
                quarantine=True,
            )

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertEqual(len(fin["coverage_gaps"]), 1)
        self.assertTrue(
            any("gate_failed" in r or "unprocessed_units" in r for r in fin["incomplete_reasons"]),
            f"quarantined ranges must block via the actionable book, got {fin['incomplete_reasons']}",
        )
        self.assertNotIn("coverage_gaps_present", fin["incomplete_reasons"])

    # ------------------------------------------------------------------
    # DSR-076: complete path with real gate inputs and usage (DSR-033)
    # ------------------------------------------------------------------
    def test_finalize_complete_with_usage(self):
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        # SR-012/026 terminal semantics: the plan scope (recon + all hunts)
        # must be processed before finalize, every attempt with exact usage.
        submitted = self._drain_all(usage_value=1)
        self.assertTrue(submitted)

        finding = Verifier().create_finding_from_candidate(
            {
                "schema_version": "2.1",
                "candidate_id": "cand-01",
                "issue": "py-01",
                "source": {"path": "app/handlers/upload.py", "line": 6, "symbol": "handle_upload", "kind": "param", "control": "c"},
                "sink": {"path": "app/storage/state.py", "line": 6, "symbol": "restore_state", "kind": "deserialization", "effect": "e"},
                "steps": [
                    {"path": "app/handlers/upload.py", "line": 6, "role": "source", "note": "n1"},
                    {"path": "app/storage/state.py", "line": 6, "role": "sink", "note": "n2"},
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
        finding["second_opinion"] = {
            "schema_version": "2.1",
            "resolution": "corroborated",
            "primary": {"verdict": "confirmed"},
            "secondary": {"verdict": "confirmed"},
        }
        fin = self.app.finalize(run_id, run_dir, findings=[finding])
        self.assertEqual(fin["final_state"], "complete")
        self.assertEqual(set(fin["gates"].values()), {"pass"})
        self.assertEqual(fin["incomplete_reasons"], [])
        self.assertNotIn("unprocessed_units", fin["incomplete_reasons"])
        self.assertTrue((run_dir / "report" / "REPORT.md").exists())

        # Usage and three-bucket budget status are recorded
        status = self.app.status(run_id, run_dir)
        hunt_budget = [b for b in status["budgets"] if b["dimension"] == "bucket_1_hunt"][0]
        self.assertGreaterEqual(hunt_budget["settled"], 1)
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            urow = conn.execute(
                "SELECT availability, source FROM usage_records WHERE run_id = ? LIMIT 1",
                (run_id,),
            ).fetchone()
        self.assertEqual(urow["availability"], "exact")
        self.assertEqual(urow["source"], "host_cli_report")

    # ------------------------------------------------------------------
    # DSR-066: stop sequence — no dispatch after pause/finalize
    # ------------------------------------------------------------------
    def test_stop_sequence_blocks_dispatch_after_pause_and_finalize(self):
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        self.app.pause(run_id, run_dir)
        with self.assertRaises(InvalidStateError):
            self.app.next(run_id, run_dir, batch_size=1)

        self.app.activate(run_id, run_dir)
        self._drain_all()

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        self.assertNotIn("unprocessed_units", fin["incomplete_reasons"])
        with self.assertRaises(InvalidStateError):
            self.app.next(run_id, run_dir, batch_size=1)

    # ------------------------------------------------------------------
    # DSR-065: retryable host failures requeue with new generation; permanent quarantines
    # ------------------------------------------------------------------
    def test_report_host_failure_retries_with_new_generation(self):
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        claim = self.app.next(run_id, run_dir, batch_size=1)[0]
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            TaskQueue(conn).fail_attempt(
                claim["attempt_id"], "HOST_FAILURE", "transient host error", retryable=True
            )

        # Next dispatch creates a new attempt with incremented generation
        claim2 = self.app.next(run_id, run_dir, batch_size=1)[0]
        self.assertEqual(claim2["generation"], 2)
        self.assertEqual(claim2["task_id"], claim["task_id"])

        # A non-retryable failure quarantines immediately
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            TaskQueue(conn).fail_attempt(
                claim2["attempt_id"], "HOST_FAILURE", "permanent host error", retryable=False
            )
            state2 = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (claim["task_id"],)
            ).fetchone()["state"]
        self.assertEqual(state2, "quarantined")

    def test_finalize_after_retries_then_success_is_complete(self):
        prep, config = self._prepared_run()
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])

        claim = self.app.next(run_id, run_dir, batch_size=1)[0]
        with contextlib.closing(get_db_connection(run_dir / "events.db")) as conn:
            TaskQueue(conn).fail_attempt(
                claim["attempt_id"], "HOST_FAILURE", "transient", retryable=True
            )
        claim2 = self.app.next(run_id, run_dir, batch_size=1)[0]
        self.assertEqual(claim2["task_id"], claim["task_id"])
        self.app.submit(
            run_id,
            claim2["attempt_id"],
            self._recon_result(claim2) if claim2.get("kind") == "recon" else self._empty_hunt_result(claim2),
            run_dir=run_dir,
        )

        # Drain the remaining plan scope so finalize can reach 'complete'.
        self._drain_all()

        finding = Verifier().create_finding_from_candidate(
            {
                "schema_version": "2.1",
                "candidate_id": "cand-02",
                "issue": "py-01",
                "source": {"path": "app/handlers/upload.py", "line": 6, "symbol": "handle_upload", "kind": "param", "control": "c"},
                "sink": {"path": "app/storage/state.py", "line": 6, "symbol": "restore_state", "kind": "deserialization", "effect": "e"},
                "steps": [
                    {"path": "app/handlers/upload.py", "line": 6, "role": "source", "note": "n1"},
                    {"path": "app/storage/state.py", "line": 6, "role": "sink", "note": "n2"},
                ],
                "guard_analysis": "none",
                "impact_claim": "RCE",
                "open_questions": [],
                "provenance": {"hunt_tasks": [claim2["task_id"]]},
            },
            "confirmed", "t-verify-2",
            impact=2, exploitability=3,
            impact_why="x", exploitability_why="y",
            verify_attempt_id="att-verify-2",
        )
        fin = self.app.finalize(run_id, run_dir, findings=[finding])
        self.assertEqual(fin["final_state"], "complete")
        self.assertNotIn("unprocessed_units", fin["incomplete_reasons"])


if __name__ == "__main__":
    unittest.main()
