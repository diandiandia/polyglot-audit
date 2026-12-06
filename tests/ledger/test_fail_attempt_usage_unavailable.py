"""Failed attempts record usage-unavailable rows (telemetry honesty).

A failed attempt has no host usage envelope; without an explicit
availability='unavailable' row the attempt is simply absent from usage,
and usage_task_coverage_ratio conflates "never completed" with "telemetry
missing" (two live runs showed exactly that confusion).
"""

import tempfile
import unittest
from pathlib import Path

from auditkit.ledger.db import init_database, Ledger
from auditkit.ledger.task_queue import TaskQueue


class TestFailAttemptUsageUnavailable(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-usage-fail-"))
        self.db_path = self.tmp / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.db = self.ledger.conn
        self.queue = TaskQueue(self.db)

    def tearDown(self):
        self.ledger.close()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seed(self):
        from auditkit.ledger.event_store import EventStore
        store = EventStore(self.db)
        store.create_run("run-u1", "snp-u1", emit_prepared=True)
        store.transition_state("run-u1", "ready", "ready")
        store.transition_state("run-u1", "active", "activate")
        from auditkit.ledger.budget import BudgetLedger
        BudgetLedger(self.db).init_three_buckets(
            "run-u1", bucket_1_hunt=4, bucket_2_verify=4, bucket_3_escalate=2
        )
        self.tid = self.queue.enqueue(
            "run-u1", "k-1", "verify",
            {
                "schema_version": "2.1",
                "task_kind": "verify",
                "role": "verify",
                "verify_task_id": "tv-c-1",
                "candidate_id": "c-1",
                "output_contract": "finding.schema.json",
                "requires_new_attempt": True,
                "input": {"guard_analysis": "untrusted hunter text"},
            },
        )
        self.queue.claim(self.tid, mode="in_session")

    def test_fail_attempt_writes_unavailable_usage_row(self):
        self._seed()
        attempt_id = self.db.execute("SELECT attempt_id FROM attempts").fetchone()[0]
        self.queue.fail_attempt(attempt_id, "HOST_TIMEOUT", "worker timed out", retryable=True)
        row = self.db.execute(
            "SELECT availability, dimension, source, reason FROM usage_records WHERE attempt_id = ?",
            (attempt_id,),
        ).fetchone()
        self.assertIsNotNone(row, "usage-unavailable row must exist for a failed attempt")
        self.assertEqual(row["availability"], "unavailable")
        self.assertEqual(row["dimension"], "total_tokens")
        self.assertEqual(row["source"], "program")
        self.assertIn("worker timed out", row["reason"])

    def test_submitted_attempt_does_not_get_unavailable_row(self):
        self._seed()
        attempt_id = self.db.execute("SELECT attempt_id FROM attempts").fetchone()[0]
        # A successfully submitted attempt keeps its real (or absent) usage;
        # fail_attempt must not touch it.
        self.db.execute("UPDATE attempts SET status = 'submitted' WHERE attempt_id = ?", (attempt_id,))
        self.queue.fail_attempt(attempt_id, "LATE_REPORT", "late failure report", retryable=True)
        n = self.db.execute(
            "SELECT count(*) FROM usage_records WHERE attempt_id = ? AND availability = 'unavailable'",
            (attempt_id,),
        ).fetchone()[0]
        self.assertEqual(n, 0)


if __name__ == "__main__":
    unittest.main()
