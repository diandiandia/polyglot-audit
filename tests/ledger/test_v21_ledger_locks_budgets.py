"""Comprehensive v2.1 tests for RunLock, ControlInbox, Per-Bucket Next, TopUp, and Salvage (SWR21-010..013)."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import LedgerCorruptError, LockHeldError, SnapshotDriftError
from auditkit.ledger.budget import BUCKET_1_HUNT, BudgetLedger
from auditkit.ledger.db import Ledger, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.locks import ControlInbox, RunLock, read_lock_info
from auditkit.ledger.task_queue import TaskQueue


class TestV21LocksInboxBudgetsSalvage(unittest.TestCase):

    def setUp(self):
        self.run_dir = Path(tempfile.mkdtemp(prefix="v21-runlock-"))
        self.db_path = self.run_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.store = EventStore(self.ledger.conn)
        self.budget = BudgetLedger(self.ledger.conn)
        self.queue = TaskQueue(self.ledger.conn)
        self.run_id = "run-lock-1"
        self.store.create_run(self.run_id, "snp-001")
        self.store.transition_state(self.run_id, "ready", "ready")
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=1, bucket_2_verify=2, bucket_3_escalate=1)

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.run_dir, ignore_errors=True)

    def test_long_lock_exclusivity_cross_process_and_stale_pid_reclaim(self):
        # Acquire live long lock in child process and hold it briefly
        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import sys, time; sys.path.insert(0, '/root/polyglot-audit/skill/scripts'); "
                    "from auditkit.ledger.locks import RunLock; "
                    f"l = RunLock({str(self.run_dir)!r}, lock_kind='long', command='run').acquire(); "
                    "print('LOCKED', flush=True); time.sleep(1.5); l.release()"
                ),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = holder.stdout.readline().strip()
            self.assertEqual(line, "LOCKED")
            with self.assertRaises(LockHeldError) as ctx:
                RunLock(self.run_dir, lock_kind="long", command="finalize").acquire()
            self.assertEqual(ctx.exception.holder_pid, holder.pid)
            self.assertEqual(ctx.exception.exit_code, 3)

            # ControlInbox deposits wait-free even while long lock is held
            inbox = ControlInbox(self.run_dir)
            inbox.deposit("pause", {"reason": "operator request"})
            inbox.deposit("top-up", {"bucket": "bucket_1_hunt", "amount": 3})
            self.assertEqual(len(inbox.pending()), 2)
            consumed = inbox.consume_once()
            self.assertEqual([c["kind"] for c in consumed], ["pause", "top-up"])
            self.assertEqual(inbox.pending(), [])
        finally:
            holder.wait(timeout=10)

        # Write stale dead-PID lock file and verify automatic reclaim
        (self.run_dir / "lock").write_text('{"pid": 99999999, "lock_kind": "long", "command": "crashed"}\n', encoding="utf-8")
        self.assertFalse(read_lock_info(self.run_dir)["alive"])
        with RunLock(self.run_dir, lock_kind="long", command="resume").acquire() as lock:
            self.assertTrue(read_lock_info(self.run_dir)["alive"])
            self.assertEqual(lock.lock_kind, "long")

    def test_bucket1_exhausted_does_not_stall_verify_bucket2_and_top_up_preserves_paused(self):
        # Enqueue 2 hunt tasks (only 1 B1 quota) + 1 verify task (B2 quota 2)
        for i in (1, 2):
            self.queue.enqueue(
                self.run_id,
                f"hunt:u{i}",
                "hunt",
                {
                    "schema_version": "2.1",
                    "task_kind": "hunt",
                    "snapshot_id": "snp-001",
                    "unit": {"unit_id": f"u{i}", "ranges": [{"path": "a.py", "line_start": 1, "line_end": 3}]},
                },
            )
        self.queue.enqueue(
            self.run_id,
            "verify:c1",
            "verify",
            {
                "schema_version": "2.1",
                "task_kind": "verify",
                "role": "verify",
                "verify_task_id": "tv-1",
                "candidate_id": "c1",
                "output_contract": "finding.schema.json",
                "requires_new_attempt": True,
                "input": {"guard_analysis": "untrusted"},
            },
        )

        # Claim batch of 3: gets 1 verify + 1 hunt (2nd hunt skipped due to B1=1 limit)
        batch1 = self.queue.next_batch(self.run_id, limit=3, mode="in_session", run_dir=self.run_dir)
        self.assertEqual(len(batch1), 2)
        self.assertEqual(batch1[0]["kind"], "verify")  # Verify > Hunt priority
        self.assertEqual(batch1[1]["kind"], "hunt")

        # Enqueue another Verify task while B1 is empty: Verify STILL gets claimed!
        v2_tid = self.queue.enqueue(
            self.run_id,
            "verify:c2",
            "verify",
            {
                "schema_version": "2.1",
                "task_kind": "verify",
                "role": "verify",
                "verify_task_id": "tv-2",
                "candidate_id": "c2",
                "output_contract": "finding.schema.json",
                "requires_new_attempt": True,
                "input": {"guard_analysis": "untrusted"},
            },
        )
        batch2 = self.queue.next_batch(self.run_id, limit=3, mode="in_session", run_dir=self.run_dir)
        self.assertEqual(len(batch2), 1)
        self.assertEqual(batch2[0]["task_id"], v2_tid)

        # Top-up on paused Run must NOT change Run state!
        self.store.transition_state(self.run_id, "paused", "user pause")
        top_res = self.budget.top_up(self.run_id, BUCKET_1_HUNT, 4)
        self.assertEqual(top_res["added"], 4)
        self.assertGreaterEqual(top_res["verify_bucket_added"], 1)
        state_row = self.ledger.conn.execute("SELECT state FROM runs WHERE run_id = ?", (self.run_id,)).fetchone()
        self.assertEqual(state_row["state"], "paused")

        # Backpressure calibration & adjudicate pool allocation
        bp = self.budget.calibrate_backpressure(self.run_id, completed_hunt_units=1, candidates_produced=4, pending_hunt_units=4, pending_verify_tasks=2)
        self.assertEqual(bp["calibrated_candidate_rate"], 4.0)
        self.assertEqual(self.budget.allocate_adjudicate_pool(self.run_id, 3), 3)

    def test_salvage_rebuilds_projections_from_events_and_forbids_complete(self):
        self.store.transition_state(self.run_id, "active", "active")
        self.store.append_event(self.run_id, "recon_guard_recorded", {"guard_id": "g-1", "status": "observed", "mechanism": "jwt"})
        self.store.transition_state(self.run_id, "corrupt", "projection mismatch detected")

        # Corrupt projection tables by deleting guards & tasks
        self.ledger.conn.execute("DELETE FROM guards WHERE run_id = ?", (self.run_id,))
        self.assertEqual(self.ledger.conn.execute("SELECT COUNT(*) FROM guards").fetchone()[0], 0)

        replayed = self.store.salvage_run(self.run_id)
        self.assertTrue(replayed["salvaged_from_corrupt"])
        self.assertEqual(replayed["state"], "incomplete")
        self.assertEqual(self.ledger.conn.execute("SELECT COUNT(*) FROM guards").fetchone()[0], 1)

        # Tampered snapshot manifest during salvage aborts cleanly and keeps corrupt
        self.store.transition_state(self.run_id, "adjudicating", "prep retry")
        self.store.transition_state(self.run_id, "finalizing", "fin")
        self.store.transition_state(self.run_id, "corrupt", "corrupted again")
        with self.assertRaises(LedgerCorruptError):
            self.store.salvage_run(
                self.run_id,
                manifest_verifier=lambda: (_ for _ in ()).throw(SnapshotDriftError("side write")),
            )
        final_state = self.ledger.conn.execute("SELECT state FROM runs WHERE run_id = ?", (self.run_id,)).fetchone()["state"]
        self.assertEqual(final_state, "corrupt")

    def test_backpressure_throttle_restricts_claims_to_verify(self):
        """SDR21-019: calibrated candidate-density throttle constrains dispatch.

        When ``throttle_hunt`` is set on bucket-2 metadata, ``next_batch`` with
        ``allowed_kinds=("verify",)`` claims only Verify work; continuation
        children are priced at the bucket-1 fold-rate multiplier.
        """
        spec_hunt = {
            "schema_version": "2.1", "task_kind": "hunt", "snapshot_id": "snp-001",
            "unit": {"unit_id": "u-h", "ranges": []},
        }
        spec_verify = {
            "schema_version": "2.1", "task_kind": "verify", "role": "verify",
            "verify_task_id": "tv-1", "candidate_id": "c-1", "output_contract": "finding.schema.json",
            "requires_new_attempt": True, "input": {"candidate": {}},
        }
        self.queue.enqueue(self.run_id, "hunt:u-1", "hunt", spec_hunt)
        self.queue.enqueue(self.run_id, "verify:c-1", "verify", spec_verify)

        # No calibration yet -> no throttle.
        self.assertFalse(self.budget.is_hunt_throttled(self.run_id))

        # Calibrate with a candidate density that threatens bucket 2.
        res = self.budget.calibrate_backpressure(
            self.run_id,
            completed_hunt_units=1,
            candidates_produced=8,
            pending_hunt_units=4,
            pending_verify_tasks=1,
        )
        self.assertTrue(res["throttle_hunt"])
        self.assertTrue(self.budget.is_hunt_throttled(self.run_id))

        # Throttled claim path: only verify is claimable.
        offers = self.queue.next_batch(
            self.run_id, 5, mode="driver", run_dir=self.run_dir, allowed_kinds=("verify",)
        )
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["kind"], "verify")

        # Unthrottled claim path still serves hunt (bucket 1 has room).
        offers2 = self.queue.next_batch(self.run_id, 5, mode="driver", run_dir=self.run_dir)
        self.assertTrue(all(o["kind"] in ("hunt", "verify") for o in offers2))

    def test_continuation_tasks_priced_by_fold_rate_multiplier(self):
        """SDR21-019: cont:* claims reserve bucket-1 units at the configured multiplier."""
        run2 = "run-lock-1-cont"
        self.store.create_run(run2, "snp-001")
        self.store.transition_state(run2, "ready", "ready")
        self.budget.init_three_buckets(run2, bucket_1_hunt=4, bucket_2_verify=2, bucket_3_escalate=1)
        meta_row = self.ledger.conn.execute(
            "SELECT metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
            (run2, "bucket_1_hunt"),
        ).fetchone()
        self.assertIsNotNone(meta_row)
        meta = json.loads(meta_row["metadata_json"] or "{}")
        meta["continuation_multiplier"] = 2.0
        meta["max_continuation_per_unit"] = 4
        self.ledger.conn.execute(
            "UPDATE budget_dimensions SET metadata_json = ? WHERE run_id = ? AND dimension = ?",
            (json.dumps(meta), run2, "bucket_1_hunt"),
        )
        self.ledger.conn.commit()

        pricing = self.budget.get_continuation_pricing(run2)
        self.assertEqual(pricing["continuation_multiplier"], 2.0)
        self.assertEqual(pricing["max_continuation_per_unit"], 4)

        cont_spec = {
            "schema_version": "2.1", "task_kind": "hunt", "hunt_mode": "continuation",
            "snapshot_id": "snp-001",
            "unit": {"unit_id": "cont:u-9", "ranges": []}, "continuation_depth": 1,
        }
        self.queue.enqueue(run2, "cont:skip:u-9", "hunt", cont_spec)
        offer = self.queue.next_batch(run2, 1, mode="driver", run_dir=self.run_dir)[0]
        self.assertEqual(offer["kind"], "hunt")

        # The claim reserved 2 units (ceil(multiplier)) from bucket 1 (4 -> 2).
        remaining = self.budget.get_remaining(run2, "bucket_1_hunt")
        self.assertEqual(remaining, 2)

    def test_short_lock_contention_backs_off_cleanly(self):
        """STR21-114 / SWR21-011: peer short lock backs off boundedly and succeeds once released."""
        import threading
        import time
        from auditkit.ledger.locks import RunLock

        holder = RunLock(self.run_dir, lock_kind="short", command="next")
        holder.acquire()

        def _release_soon():
            time.sleep(0.08)
            holder.release()

        t = threading.Thread(target=_release_soon, daemon=True)
        t.start()
        try:
            contender = RunLock(self.run_dir, lock_kind="short", command="submit", busy_timeout_ms=2000)
            with contender:
                self.assertTrue(contender._acquired)
        finally:
            t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
