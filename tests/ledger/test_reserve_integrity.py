"""Three-bucket isolation & reserve integrity tests (SWR21-013)."""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.contracts.errors import BudgetExhaustedError, InvalidInputError
from auditkit.ledger.budget import BUCKET_1_HUNT, BUCKET_2_VERIFY, BUCKET_3_ESCALATE, BudgetLedger
from auditkit.ledger.db import Ledger, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue


class TestReserveIntegrityV21(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-reserve-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.conn = self.ledger.conn
        self.store = EventStore(self.conn)
        self.budget = BudgetLedger(self.conn)
        self.run_id = "run-res-v21"
        self.store.create_run(self.run_id, "snp-001")
        self.store.transition_state(self.run_id, "ready", "ready")

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_uninitialized_or_empty_bucket_fails_closed_with_budget_exhausted(self):
        with self.assertRaises(BudgetExhaustedError):
            self.budget.reserve(self.run_id, BUCKET_1_HUNT, "att-uninit", 1)

        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=1, bucket_2_verify=2, bucket_3_escalate=0)
        self.assertTrue(self.budget.reserve(self.run_id, BUCKET_1_HUNT, "att-1", 1))
        with self.assertRaises(BudgetExhaustedError) as ctx:
            self.budget.reserve(self.run_id, BUCKET_1_HUNT, "att-2", 1)
        self.assertEqual(ctx.exception.bucket, BUCKET_1_HUNT)
        # Verify bucket 2 remains untouched and available
        self.assertEqual(self.budget.get_remaining(self.run_id, BUCKET_2_VERIFY), 2)

    def test_non_budget_exception_during_claim_rolls_back_cleanly(self):
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=2, bucket_2_verify=2)
        q = TaskQueue(self.conn)
        tid = q.enqueue(
            self.run_id,
            "hunt:u1",
            "hunt",
            {
                "schema_version": "2.1",
                "task_kind": "hunt",
                "snapshot_id": "snp-001",
                "unit": {"unit_id": "u1", "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}]},
            },
        )
        with mock.patch.object(q.budget, "reserve", side_effect=RuntimeError("disk i/o fault")):
            with self.assertRaises(RuntimeError):
                q.claim(tid, mode="driver")
        row = self.conn.execute("SELECT state, generation FROM tasks WHERE task_id = ?", (tid,)).fetchone()
        self.assertEqual(row["state"], "pending")
        self.assertEqual(row["generation"], 0)

    def test_forbid_bucket2_backflow_to_bucket1_allow_cede_to_bucket3(self):
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=1, bucket_2_verify=5, bucket_3_escalate=0)
        with self.assertRaises(InvalidInputError):
            self.budget.cede_bucket2_to_bucket3(self.run_id, 2, target_bucket=BUCKET_1_HUNT)

        res = self.budget.cede_bucket2_to_bucket3(self.run_id, 2, target_bucket=BUCKET_3_ESCALATE)
        self.assertEqual(res["bucket_2_remaining"], 3)
        self.assertEqual(res["bucket_3_remaining"], 2)


if __name__ == "__main__":
    unittest.main()
