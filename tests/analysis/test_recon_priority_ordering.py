"""Recon dispatch priority (STR21-111 / SDR21-025 flow-down).

`Recon` must carry the highest dispatch priority (`priority=40`) so the guard
baseline lands before ordinary units; adjacent Hunt slots pulled before S1
completes receive an explicit `"unknown"` guard baseline.
"""

import unittest

from auditkit.app.service import (
    RECON_TASK_PRIORITY,
    SECOND_OPINION_TASK_PRIORITY,
    VERIFY_TASK_PRIORITY,
    _hunt_dispatch_priority,
)

_HUNT_TIERS = ("T1", "T2", "T3", "T4")
_SURFACES = ("remote", "local", "internal")


class TestReconDispatchPriority(unittest.TestCase):

    def test_recon_priority_is_40_and_topmost(self):
        self.assertEqual(RECON_TASK_PRIORITY, 40)
        self.assertGreater(RECON_TASK_PRIORITY, SECOND_OPINION_TASK_PRIORITY)
        self.assertGreater(RECON_TASK_PRIORITY, VERIFY_TASK_PRIORITY)

    def test_every_hunt_priority_stays_below_recon(self):
        for tier in _HUNT_TIERS:
            for surface in _SURFACES:
                unit = {"tier": tier, "surface_class": surface}
                prio = _hunt_dispatch_priority(unit)
                self.assertLess(
                    prio,
                    RECON_TASK_PRIORITY,
                    f"hunt {tier}/{surface} priority {prio} must stay below recon",
                )

    def test_hunt_priority_capped_below_verify(self):
        top_hunt = max(
            _hunt_dispatch_priority({"tier": t, "surface_class": s})
            for t in _HUNT_TIERS
            for s in _SURFACES
        )
        self.assertLess(top_hunt, VERIFY_TASK_PRIORITY)

    def test_queue_orders_recon_before_hunt(self):
        # The tasks table orders by priority DESC inside equal buckets: a pending
        # recon task (priority 40) must be claimed before any pending hunt task.
        from auditkit.ledger.budget import BudgetLedger
        from auditkit.ledger.db import init_database, Ledger
        from auditkit.ledger.event_store import EventStore
        from auditkit.ledger.task_queue import TaskQueue
        import tempfile, shutil
        from pathlib import Path

        tmp = Path(tempfile.mkdtemp(prefix="v21-recon-prio-"))
        try:
            db = tmp / "events.db"
            init_database(db)
            conn = Ledger(db).conn
            store = EventStore(conn)
            store.create_run("run-prio", "snp-prio")
            store.transition_state("run-prio", "ready", "ready")
            BudgetLedger(conn).init_three_buckets("run-prio", bucket_1_hunt=4, bucket_2_verify=4, bucket_3_escalate=1)
            store.transition_state("run-prio", "active", "active")
            q = TaskQueue(conn)
            # Spec shape conformance is covered by task_spec schema tests; this
            # test targets the queue's priority DESC ordering only.
            unit = {"unit_id": "u-x", "language": "python",
                    "ranges": [{"path": "a.py", "line_start": 1, "line_end": 3}]}
            hunt_spec = {"schema_version": "2.1", "task_kind": "hunt",
                         "snapshot_id": "snp-prio", "unit": unit}
            recon_spec = {"schema_version": "2.1", "task_kind": "recon", "role": "hunt",
                          "snapshot_id": "snp-prio", "unit": unit}
            q.enqueue("run-prio", "hunt:u-x", "hunt", hunt_spec, priority=10, validate_spec=False)
            q.enqueue("run-prio", "recon:baseline", "recon", recon_spec,
                      priority=RECON_TASK_PRIORITY, validate_spec=False)
            batch = q.next_batch("run-prio", 1, mode="in_session", run_dir=tmp)[0]
            self.assertEqual(batch["kind"], "recon", "recon must be claimed before any hunt task")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
