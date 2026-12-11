"""`resume --patch-holes` hole-targeted remediation (`RUN-LESSONS sf-011` / SDR21-057 / SWR21-028 / STR21-130).

The append-only ledger never turns an uncovered-tail gap into follow-up work;
a storm-killed run could only be remediated by a full fresh run. patch-holes
reconciles plan-unit context gaps (same math as finalize's unmet units),
enqueues idempotent `patch:` hunt tasks for exactly the missing ranges, and
`run` re-activates an incomplete run to consume them (FSM incomplete->active).
"""

import shutil
import unittest

from auditkit.contracts.errors import InvalidInputError, StateError

from tests.e2e.test_pipeline_closure import (
    FIXTURES_APP,
    PipelineClosureBase,
    guard_record,
    hunt_result,
    recon_result,
    usage_exact,
)


class TestPatchHoles(PipelineClosureBase):
    def _incomplete_run_with_hole(self, target_path):
        """A finalized-incomplete run with a real context hole: the hunt ran
        (packet-publish normally registers full-range context_supplied), then
        one path's intervals are removed -- exactly the ledger shape a storm
        killed dispatch or an overflowed unrecorded tail leaves behind."""
        self.prepared_pyapp()
        self.drain_recon(guards=(guard_record(),))
        for c in self.claim_all():
            if c["kind"] == "verify":
                self._release(c)
                continue
            self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))
        from auditkit.ledger.db import get_db_connection

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            conn.execute(
                "DELETE FROM coverage_intervals WHERE run_id = ? AND dimension = 'context_supplied' AND path = ?",
                (self.run_id, target_path),
            )
            conn.commit()
        finally:
            conn.close()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        return fin

    TARGET_PATH = "handlers/upload.py"

    def test_patch_holes_enqueues_targeted_tasks_on_incomplete(self):
        self._incomplete_run_with_hole(self.TARGET_PATH)
        res = self.app.resume(self.run_id, self.run_dir, patch_holes=True)
        ph = res["patch_holes"]
        self.assertGreater(ph["tasks_enqueued"], 0)
        self.assertGreater(ph["units_with_holes"], 0)
        self.assertEqual(res["state"], "incomplete")  # enqueueing is not a transition
        # Idempotency: task_key `patch:<unit>:<n>` -- a second pass enqueues
        # nothing new while the queued tasks exist.
        res2 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)
        self.assertEqual(res2["patch_holes"]["tasks_enqueued"], 0)

    def test_patch_holes_rejected_on_ready(self):
        # prepare without activating: 'ready' is not a patch-holes state.
        target = self.temp_dir / "target-ready"
        shutil.copytree(FIXTURES_APP, target)
        self.app.prepare(target, self.run_dir, self.make_config(target))
        with self.assertRaises(StateError):
            self.app.resume(self.run_id, self.run_dir, patch_holes=True)

    def test_patch_holes_mutually_exclusive_with_top_up(self):
        self._incomplete_run_with_hole(self.TARGET_PATH)
        with self.assertRaises(InvalidInputError):
            self.app.resume(
                self.run_id, self.run_dir, patch_holes=True, top_up="bucket_1_hunt=1"
            )

    def test_run_consumes_patch_tasks_from_incomplete(self):
        self._incomplete_run_with_hole(self.TARGET_PATH)
        ph = self.app.resume(self.run_id, self.run_dir, patch_holes=True)
        self.assertGreater(ph["patch_holes"]["tasks_enqueued"], 0)
        # Bare run on incomplete with pending patch work: activates via the
        # FSM's incomplete -> active edge and drives the patch tasks.
        ran = self.app.run(self.run_dir, run_id=self.run_id, host="session")
        self.assertEqual(ran["state"], "active")
        claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
        from auditkit.ledger.db import get_db_connection

        def _task_key(claim):
            conn = get_db_connection(self.run_dir / "events.db")
            try:
                row = conn.execute(
                    "SELECT task_key FROM tasks WHERE task_id = ?", (claim["task_id"],)
                ).fetchone()
                return str(row["task_key"]) if row else ""
            finally:
                conn.close()

        patch_claims = [c for c in claims if _task_key(c).startswith("patch:")]
        self.assertTrue(patch_claims)
        for c in patch_claims:
            self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))

    def test_bare_run_without_patch_work_refused(self):
        self._incomplete_run_with_hole(self.TARGET_PATH)
        with self.assertRaises(StateError):
            self.app.run(self.run_dir, run_id=self.run_id, host="session")

    def test_patch_holes_long_lock_deposits_inbox_message(self):
        """Regression (2026-12-11 external review): with an active driver
        ``long`` lock held, ``resume --patch-holes`` must queue through the
        control inbox. ``deposit()`` validates kinds against CONTROL_KINDS,
        which lacked ``patch-holes`` -- the deposit raised InvalidInputError
        instead of queueing. The deposited message must be a legal, consumable
        control message."""
        from auditkit.ledger.locks import CONTROL_KINDS, ControlInbox, RunLock

        self.assertIn("patch-holes", CONTROL_KINDS)
        self._incomplete_run_with_hole(self.TARGET_PATH)
        lock = RunLock(self.run_dir, lock_kind="long", command="run")
        lock.acquire()
        try:
            res = self.app.resume(self.run_id, self.run_dir, patch_holes=True)
            self.assertTrue(res.get("queued_to_inbox"))
            self.assertEqual(res.get("state"), "incomplete")
        finally:
            lock.release()
        consumed = ControlInbox(self.run_dir).consume_once()
        self.assertEqual([m["kind"] for m in consumed], ["patch-holes"])


if __name__ == "__main__":
    unittest.main()
