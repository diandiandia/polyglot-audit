"""Concurrency tests for atomic claim, last-budget mutex, and unique event revisions (v2.1)."""

import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from auditkit.contracts.errors import BudgetExhaustedError
from auditkit.ledger.budget import BUCKET_1_HUNT, BudgetLedger
from auditkit.ledger.db import get_db_connection, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue

NUM_WORKERS = 8


class TestAtomicClaimAndReserveV21(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-atomic-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        conn = get_db_connection(self.db_path)
        self.run_id = "run-race-v21"
        store = EventStore(conn)
        store.create_run(self.run_id, "snp-001")
        store.transition_state(self.run_id, "ready", "ready for workers")
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _run_workers(self, worker_fn):
        barrier = threading.Barrier(NUM_WORKERS)
        results = [None] * NUM_WORKERS
        errors = [None] * NUM_WORKERS

        def wrapper(idx: int) -> None:
            conn = get_db_connection(self.db_path)
            try:
                barrier.wait(timeout=10)
                results[idx] = worker_fn(conn, idx)
            except Exception as exc:  # noqa: BLE001
                errors[idx] = exc
            finally:
                conn.close()

        threads = [threading.Thread(target=wrapper, args=(i,)) for i in range(NUM_WORKERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        return results, errors

    def test_concurrent_next_batch_same_task_single_winner(self):
        setup_conn = get_db_connection(self.db_path)
        BudgetLedger(setup_conn).init_three_buckets(self.run_id, bucket_1_hunt=5, bucket_2_verify=5)
        TaskQueue(setup_conn).enqueue(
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
        setup_conn.close()

        def worker(conn, _idx):
            return TaskQueue(conn).next_batch(self.run_id, limit=1, mode="driver")

        results, errors = self._run_workers(worker)
        for i, e in enumerate(errors):
            self.assertIsNone(e, f"worker {i} raised unexpected error: {e}")

        claimed_counts = [len(r or []) for r in results]
        self.assertEqual(sum(claimed_counts), 1, f"exactly one claim must win, got {claimed_counts}")

    def test_concurrent_reserve_last_bucket_unit_mutex(self):
        setup_conn = get_db_connection(self.db_path)
        BudgetLedger(setup_conn).init_three_buckets(self.run_id, bucket_1_hunt=1, bucket_2_verify=1)
        setup_conn.close()

        def worker(conn, idx):
            return BudgetLedger(conn).reserve(self.run_id, BUCKET_1_HUNT, f"att-{idx}", 1)

        results, errors = self._run_workers(worker)
        successes = [r for r in results if r is True]
        exhausted = [e for e in errors if isinstance(e, BudgetExhaustedError)]
        other = [e for e in errors if e is not None and not isinstance(e, BudgetExhaustedError)]

        self.assertEqual(other, [])
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(exhausted), NUM_WORKERS - 1)


if __name__ == "__main__":
    unittest.main()
