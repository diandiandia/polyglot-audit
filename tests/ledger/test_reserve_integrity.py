"""Three-bucket isolation & reserve integrity tests (SWR21-013)."""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.contracts.errors import BudgetExhaustedError, InvalidInputError, StateError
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

        # SDR21-019: replay of budget_adjusted deltas must reproduce BOTH bucket
        # limits after a cede (bucket 2 loses exactly what bucket 3 gains).
        replayed = self.store.replay_events(self.run_id)["budgets"]
        limits = {
            r["dimension"]: r["limit_val"]
            for r in self.conn.execute(
                "SELECT dimension, limit_val FROM budget_dimensions WHERE run_id = ?", (self.run_id,)
            )
        }
        self.assertEqual(replayed[BUCKET_2_VERIFY], limits[BUCKET_2_VERIFY])
        self.assertEqual(replayed[BUCKET_3_ESCALATE], limits[BUCKET_3_ESCALATE])

    def test_cede_only_moves_tail_residual_once_hunt_and_verify_drained(self):
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=2, bucket_2_verify=4, bucket_3_escalate=0)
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
        with self.assertRaises(StateError):
            self.budget.cede_bucket2_to_bucket3(self.run_id, 1)
        self.assertEqual(self.budget.get_remaining(self.run_id, BUCKET_3_ESCALATE), 0)

        self.conn.execute("UPDATE tasks SET state = 'done' WHERE task_id = ?", (tid,))
        self.budget.cede_bucket2_to_bucket3(self.run_id, 1)
        self.assertEqual(self.budget.get_remaining(self.run_id, BUCKET_3_ESCALATE), 1)
        with self.assertRaises(BudgetExhaustedError):
            self.budget.cede_bucket2_to_bucket3(self.run_id, 4)

    def test_s4_reservations_require_authorization_and_track_sub_quota(self):
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=1, bucket_2_verify=1, bucket_3_escalate=2)
        # Not authorized (prepare without --enable-s4): S4 gate closed.
        with self.assertRaises(BudgetExhaustedError):
            self.budget.reserve_s4(self.run_id, "s4:a")
        self.assertEqual(self.budget.get_remaining(self.run_id, BUCKET_3_ESCALATE), 2)

        self.assertEqual(self.budget.authorize_s4(self.run_id), {"s4_limit": 2, "s4_consumed": 0})
        self.budget.reserve_s4(self.run_id, "s4:a")
        self.assertEqual(self.budget.settle_s4(self.run_id, "s4:a"), 1)
        self.budget.reserve_s4(self.run_id, "s4:b")
        self.budget.settle_s4(self.run_id, "s4:b")
        meta = self.budget.get_dimension_metadata(self.run_id, BUCKET_3_ESCALATE)
        self.assertEqual((meta["s4_consumed"], meta["s4_limit"]), (2, 2))
        with self.assertRaises(BudgetExhaustedError) as ctx:
            self.budget.reserve_s4(self.run_id, "s4:c")
        self.assertEqual(ctx.exception.bucket, BUCKET_3_ESCALATE)

        # S4 shares bucket 3: an operator top-up of bucket 3 extends the S4 share.
        self.budget.top_up(self.run_id, BUCKET_3_ESCALATE, 1)
        self.budget.reserve_s4(self.run_id, "s4:c")
        self.assertEqual(
            self.budget.get_dimension_metadata(self.run_id, BUCKET_3_ESCALATE)["s4_limit"], 3
        )

    def test_second_opinion_cap_is_effective_zero_or_one(self):
        for configured, expected in ((0, 0), (1, 1), (2, 1)):
            run_id = f"run-so-{configured}"
            self.store.create_run(run_id, "snp-001")
            self.budget.init_three_buckets(
                run_id, bucket_1_hunt=1, bucket_2_verify=1, max_second_opinion_per_candidate=configured
            )
            self.assertEqual(self.budget.second_opinion_cap(run_id), expected)
        with self.assertRaises(InvalidInputError):
            self.budget.init_three_buckets(
                "run-so-0", bucket_1_hunt=1, bucket_2_verify=1, max_second_opinion_per_candidate=-1
            )


if __name__ == "__main__":
    unittest.main()
