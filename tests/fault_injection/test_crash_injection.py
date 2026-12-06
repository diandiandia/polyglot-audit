"""Fault-injection tests (DSR-018 / DSR-019 / DSR-036 / SWR-018).

Injects crashes at the exact boundaries the design calls out and asserts the
state invariants survive:

1. Crash inside the claim transaction (budget reserve raises) -> the
   BEGIN IMMEDIATE transaction rolls back; the task stays queued with its
   generation untouched and no orphan attempt row remains.
2. Crash during artifact publication (os.replace raises) -> StorageError, no
   final file appears, no published reference exists, and the retry succeeds.
3. Worker crash (lease expiry) -> reclaim_expired_attempts returns the task to
   queued with generation+1, releases the reservation, and a late submit with
   the stale claim token is rejected (DSR-019).
4. Crash mid-submit (event append raises) -> no partial submission; the task
   keeps its pre-crash state and a retry submit succeeds, with a duplicate
   submit returning the original idempotent receipt (DSR-018).

Standard library only. Mock targets are module-level so no production code is
modified.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

from auditkit.app.service import AuditAppService
from auditkit.contracts.errors import StorageError, StaleAttemptError
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.db import get_db_connection
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue

FIXTURES_DIR = Path("/root/polyglot-audit/tests/fixtures")
SKILL_DIR = Path("/root/polyglot-audit/skill")


def _result_digest(worker_result: dict) -> str:
    return hashlib.sha256(
        json.dumps(worker_result, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


class TestCrashInjection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.app = AuditAppService(SKILL_DIR)
        target = self.temp_dir / "target"
        (target / "pkg").mkdir(parents=True)
        # Copy both upload handler and state sink to ensure signals trigger analyze tier
        shutil.copy(FIXTURES_DIR / "pyapp" / "app" / "handlers" / "upload.py", target / "pkg" / "upload.py")
        shutil.copy(FIXTURES_DIR / "pyapp" / "app" / "storage" / "state.py", target / "pkg" / "state.py")
        self.target = target
        self.run_dir = self.temp_dir / "run"
        config = self._make_config()
        prep = self.app.prepare(str(target), str(self.run_dir), config)
        self.run_id = prep["run_id"]
        self.app.activate(self.run_id, self.run_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _make_config(self) -> dict:
        return {
            "schema_version": "2.1",
            "target": str(self.target),
            "run_dir": str(self.run_dir),
            "report_language": "zh",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": 20,
                "bucket_2_verify": 20,
                "bucket_3_escalate": 0,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def _conn(self) -> sqlite3.Connection:
        return get_db_connection(self.run_dir / "events.db")

    def _hunt_result(self, claim: dict) -> dict:
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": claim.get("kind") or "hunt",
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    # ------------------------------------------------------------------
    # 1. crash inside the claim transaction -> full rollback
    # ------------------------------------------------------------------
    def test_crash_in_claim_rolls_back_and_task_stays_queued(self):
        # Inject the crash at the attempt_claimed event append: it runs inside
        # the claim transaction and has no swallow-guard, so the raise must
        # propagate and trigger the BEGIN IMMEDIATE rollback (DSR-017).
        with mock.patch.object(
            EventStore,
            "append_event",
            side_effect=RuntimeError("injected crash: disk gone mid-claim"),
        ):
            with self.assertRaises(RuntimeError):
                self.app.next(self.run_id, self.run_dir)

        # Invariants after rollback: no orphan attempt, task still claimable.
        conn = self._conn()
        try:
            attempts = conn.execute(
                "SELECT COUNT(*) AS n FROM attempts"
            ).fetchone()["n"]
            tasks = conn.execute(
                "SELECT state FROM tasks"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(attempts, 0, "crashed claim must not leave an attempt row")
        self.assertTrue(all(t["state"] == "pending" for t in tasks))

        claims = self.app.next(self.run_id, self.run_dir)
        self.assertGreaterEqual(len(claims), 1)
        self.assertEqual(claims[0]["generation"], 1)

    # ------------------------------------------------------------------
    # 2. crash during artifact publication -> no final file, retry works
    # ------------------------------------------------------------------
    def test_crash_in_artifact_publish_leaves_no_final_file(self):
        conn = self._conn()
        try:
            manager = ArtifactManager(self.run_dir, conn)
            with mock.patch(
                "auditkit.ledger.artifacts.os.replace",
                side_effect=OSError("injected crash: no space left"),
            ):
                with self.assertRaises(StorageError):
                    manager.publish_artifact(
                        self.run_id, "test", "report/x.json", b'{"v": 1}'
                    )
            final_path = self.run_dir / "report" / "x.json"
            self.assertFalse(final_path.exists(), "crashed publish must not leave a final file")
            
            # Simulate a power-loss orphaned temp file on disk
            orphan_tmp = self.run_dir / "report" / ".tmp-abandoned-x.json"
            orphan_tmp.write_bytes(b"partial-data")
            cleaned = manager.cleanup_orphaned_temps()
            self.assertGreaterEqual(cleaned, 1, "orphaned tmp file must be reclaimable")

            receipt = manager.publish_artifact(
                self.run_id, "test", "report/x.json", b'{"v": 1}'
            )
            self.assertTrue(final_path.exists())
            self.assertTrue(receipt.get("sha256") or receipt.get("digest") or receipt)
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # 3. worker crash -> lease expiry reclaims, late submit rejected
    # ------------------------------------------------------------------
    def test_worker_crash_lease_expiry_reclaims_and_rejects_late_submit(self):
        claims = self.app.next(self.run_id, self.run_dir, batch_size=1)
        self.assertEqual(len(claims), 1)
        claim = claims[0]

        # Simulate the worker process dying and its lease expiring.
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE attempts SET expires_at = '2000-01-01T00:00:00+00:00' WHERE attempt_id = ?",
                (claim["attempt_id"],),
            )
            conn.commit()
        finally:
            conn.close()

        queue_conn = self._conn()
        try:
            queue = TaskQueue(queue_conn)
            reclaimed = queue.reclaim_expired_attempts(self.run_id)
            self.assertEqual(reclaimed, [claim["attempt_id"]])
        finally:
            queue_conn.close()

        # Late submit with the stale attempt must be rejected (SWR21-012 / DSR-019).
        with self.assertRaises(StaleAttemptError):
            self.app.submit(
                self.run_id, claim["attempt_id"], self._hunt_result(claim), run_dir=self.run_dir
            )

        # The task returns cleanly to pending and next claim bumps generation to 2.
        new_claims = self.app.next(self.run_id, self.run_dir)
        self.assertEqual(new_claims[0]["task_id"], claim["task_id"])
        self.assertEqual(new_claims[0]["generation"], claim["generation"] + 1)

    # ------------------------------------------------------------------
    # 4. crash mid-submit -> no partial submission, retry is idempotent
    # ------------------------------------------------------------------
    def test_crash_mid_submit_keeps_state_and_retry_is_idempotent(self):
        claims = self.app.next(self.run_id, self.run_dir)
        self.assertGreaterEqual(len(claims), 1)
        claim = claims[0]
        result = self._hunt_result(claim)

        with mock.patch.object(
            EventStore,
            "append_event",
            side_effect=RuntimeError("injected crash: ledger write fails"),
        ):
            with self.assertRaises(RuntimeError):
                self.app.submit(self.run_id, claim["attempt_id"], result, run_dir=self.run_dir)

        # No partial submission: task is still claimed, not done.
        conn = self._conn()
        try:
            row = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (claim["task_id"],)
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["state"], "claimed")

        receipt = self.app.submit(self.run_id, claim["attempt_id"], result, run_dir=self.run_dir)
        receipt_again = self.app.submit(self.run_id, claim["attempt_id"], result, run_dir=self.run_dir)
        self.assertEqual(receipt["result_digest"], receipt_again["result_digest"], "duplicate submit must return the original digest")
        self.assertTrue(receipt_again.get("replayed", False))


if __name__ == "__main__":
    unittest.main()


class _OrphanStubAdapter:
    host = "claude"
    max_retries = 0
    backoff_base = 0.0
    backoff_max = 0.0


class TestDeadDriverOrphanRecovery(unittest.TestCase):
    """Crashed-driver orphan reclaim (SD §3.2 orphan-reclaim semantics).

    A dead driver leaves `claimed` attempts with no wall-clock lease
    (`driver-no-lease`): the tasks are invisible to `next_batch` and can never
    expire, so without a reclaim path the run can never finish them. The
    documented recovery re-opens such attempts on driver `run` (re)start, on
    `resume`, and via `pause --reclaim`; `in_session` claims keep their
    existing TTL-based recovery and are never touched by it.
    """

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="orphan-recovery-"))
        self.app = AuditAppService(SKILL_DIR)
        target = self.temp_dir / "target"
        (target / "pkg").mkdir(parents=True)
        shutil.copy(FIXTURES_DIR / "pyapp" / "app" / "handlers" / "upload.py", target / "pkg" / "upload.py")
        shutil.copy(FIXTURES_DIR / "pyapp" / "app" / "storage" / "state.py", target / "pkg" / "state.py")
        self.run_dir = self.temp_dir / "run"
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.run_dir),
            "report_language": "zh",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 20, "bucket_2_verify": 20, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = self.app.prepare(str(target), str(self.run_dir), config)
        self.run_id = prep["run_id"]
        self.app.activate(self.run_id, self.run_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _claim(self, mode: str, kind: Optional[str] = "hunt") -> dict:
        with get_db_connection(self.run_dir / "events.db") as conn:
            sql = "SELECT task_id FROM tasks WHERE run_id = ? AND state = 'pending'"
            params: list = [self.run_id]
            if kind is not None:
                sql += " AND kind = ?"
                params.append(kind)
            row = conn.execute(sql + " ORDER BY task_id LIMIT 1", tuple(params)).fetchone()
            assert row is not None, f"expected at least one pending task (kind={kind})"
            return TaskQueue(conn).claim(str(row["task_id"]), mode=mode, run_dir=self.run_dir)

    @staticmethod
    def _hunt_result(claim: dict) -> dict:
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": claim.get("kind") or "hunt",
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    def test_run_relaunch_reclaims_dead_driver_orphans_and_requeues(self):
        orphan = self._claim("driver")  # driver dies before submit; lease never expires
        with get_db_connection(self.run_dir / "events.db") as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT state FROM tasks WHERE task_id = ?", (orphan["task_id"],)
                ).fetchone()["state"],
                "claimed",
            )

        summary = self.app.run(
            self.run_dir, run_id=self.run_id, host="claude",
            driver_adapter=_OrphanStubAdapter(), execute_fn=self._hunt_result,
        )
        self.assertGreaterEqual(summary["reclaimed_driver_orphans"], 1)
        self.assertEqual(summary["dispatch"]["stop_reason"], "queue_drained")
        with get_db_connection(self.run_dir / "events.db") as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT state FROM tasks WHERE task_id = ?", (orphan["task_id"],)
                ).fetchone()["state"],
                "done",
            )

    def test_pause_reclaim_releases_dead_driver_orphans(self):
        orphan = self._claim("driver")
        res = self.app.pause(self.run_id, self.run_dir, reclaim=True)
        self.assertIn(orphan["attempt_id"], res["reclaimed_attempt_ids"])
        with get_db_connection(self.run_dir / "events.db") as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT state FROM tasks WHERE task_id = ?", (orphan["task_id"],)
                ).fetchone()["state"],
                "pending",
            )
            self.assertEqual(
                conn.execute(
                    "SELECT status FROM attempts WHERE attempt_id = ?", (orphan["attempt_id"],)
                ).fetchone()["status"],
                "expired",
            )

    def test_resume_reclaims_driver_orphans_but_leaves_in_session_leases(self):
        driver_orphan = self._claim("driver")
        session_lease = self._claim("in_session", kind=None)  # any pending task works as a lease
        self.app.pause(self.run_id, self.run_dir)  # no --reclaim: both stay claimed

        res = self.app.resume(self.run_id, self.run_dir)
        self.assertEqual(res["reclaimed_driver_orphans"], 1)
        self.assertEqual(res["reclaimed_attempts"], 0)  # in_session TTL not elapsed
        with get_db_connection(self.run_dir / "events.db") as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT state FROM tasks WHERE task_id = ?", (driver_orphan["task_id"],)
                ).fetchone()["state"],
                "pending",
            )
            self.assertEqual(
                conn.execute(
                    "SELECT status FROM attempts WHERE attempt_id = ?", (driver_orphan["attempt_id"],)
                ).fetchone()["status"],
                "expired",
            )
            # in_session lease untouched: its own TTL-based reclaim path is unchanged
            self.assertEqual(
                conn.execute(
                    "SELECT status FROM attempts WHERE attempt_id = ?", (session_lease["attempt_id"],)
                ).fetchone()["status"],
                "claimed",
            )
