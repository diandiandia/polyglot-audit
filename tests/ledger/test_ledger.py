"""Tests for v2.1 SQLite ledger, 15-event allowlist, dual-mode claims, single-TX submit, and artifacts."""

import datetime
import json
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import ContentConflictError, InvalidInputError, LedgerCorruptError, RegistryUnregisteredError, StaleAttemptError, StateError, ValidationRejected, VersionMismatchError
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import BudgetLedger
from auditkit.ledger.db import Ledger, check_version_compatibility, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue
from auditkit.ledger.usage import parse_usage


def _hunt_spec(unit_id: str = "u-1") -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "hunt",
        "snapshot_id": "snp-001",
        "unit": {
            "unit_id": unit_id,
            "ranges": [{"path": "app.py", "line_start": 1, "line_end": 10}],
        },
    }


def _verify_spec(cand_id: str = "c-1") -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "verify",
        "role": "verify",
        "verify_task_id": f"tv-{cand_id}",
        "candidate_id": cand_id,
        "output_contract": "finding.schema.json",
        "requires_new_attempt": True,
        "input": {"guard_analysis": "untrusted hunter text"},
    }


def _worker_result(task_id: str, attempt_id: str, kind: str = "hunt", **extra) -> dict:
    doc = {
        "schema_version": "2.1",
        "task_id": task_id,
        "attempt_id": attempt_id,
        "kind": kind,
        "cards_cited": ["other:unit-test"],
        "coverage": [
            {
                "snapshot_id": "snp-001",
                "unit_id": "u-1",
                "dimension": "context_supplied",
                "ranges": [{"path": "app.py", "line_start": 1, "line_end": 10}],
            }
        ],
        "records": [],
        "overflow": [],
    }
    doc.update(extra)
    return doc


class TestLedgerV21(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-ledger-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.conn = self.ledger.conn
        self.store = EventStore(self.conn)
        self.budget = BudgetLedger(self.conn)
        self.run_id = "run-test-1"
        self.store.create_run(self.run_id, "snp-001")
        self.store.transition_state(self.run_id, "ready", "S0 and G0 complete")
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=2)
        self.queue = TaskQueue(self.conn)

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_event_store_monotone_revision_and_allowlist(self):
        events = self.store.get_events(self.run_id)
        revs = [e["revision"] for e in events]
        self.assertEqual(revs, list(range(1, len(events) + 1)))

        # Unregistered custom event must be refused by registry
        with self.assertRaises(RegistryUnregisteredError):
            self.store.append_event(self.run_id, "unregistered_event_xyz", {"k": 1})

        # Unknown payload version refused cleanly
        with self.assertRaises(VersionMismatchError):
            self.store.append_event(self.run_id, "analysis_gap_recorded", {"gap_kind": "g", "reason": "r"}, payload_version="9.9")

    def test_task_queue_in_session_0600_claim_and_token_hash_only(self):
        tid = self.queue.enqueue(self.run_id, "hunt:u-1", "hunt", _hunt_spec("u-1"))
        offer = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir)

        # Stdout offer never exposes plaintext token
        self.assertNotIn("claim_token", offer)
        claim_file = self.temp_dir / offer["claim_path"]
        self.assertTrue(claim_file.is_file())
        self.assertEqual(stat.S_IMODE(claim_file.stat().st_mode), 0o600)

        claim_disk = json.loads(claim_file.read_text(encoding="utf-8"))
        raw_token = claim_disk["claim_token"]

        db_claim = self.conn.execute(
            "SELECT token_sha256, generation FROM claims WHERE attempt_id = ?",
            (offer["attempt_id"],),
        ).fetchone()
        self.assertIsNotNone(db_claim)
        self.assertNotEqual(db_claim["token_sha256"], raw_token)
        self.assertEqual(len(db_claim["token_sha256"]), 64)

    def test_driver_mode_claim_does_not_write_claim_json(self):
        """STR21-115 / SWR21-012: driver mode keeps claims ephemeral in memory (no claim.json on disk)."""
        tid = self.queue.enqueue(self.run_id, "hunt:u-drv", "hunt", _hunt_spec("u-drv"))
        offer = self.queue.claim(tid, mode="driver", run_dir=self.temp_dir)
        self.assertNotIn("claim_path", offer)
        self.assertEqual(offer["expires_at"], "driver-no-lease")
        self.assertFalse((self.temp_dir / "tasks" / tid / "attempts" / offer["attempt_id"] / "claim.json").exists())
        cnt = self.conn.execute(
            "SELECT count(*) FROM claims WHERE attempt_id = ?", (offer["attempt_id"],)
        ).fetchone()[0]
        self.assertEqual(cnt, 0)

    def test_submit_idempotency_content_conflict_dry_run_and_validation_rejected(self):
        tid = self.queue.enqueue(self.run_id, "hunt:u-1", "hunt", _hunt_spec("u-1"))
        offer = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir)
        att_id = offer["attempt_id"]
        valid_res = _worker_result(tid, att_id, "hunt")

        # --dry-run validates without committing state
        dry = self.queue.submit(att_id, valid_res, mode="in_session", run_dir=self.temp_dir, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertTrue(dry["valid"])
        trow = self.conn.execute("SELECT state FROM tasks WHERE task_id = ?", (tid,)).fetchone()
        self.assertEqual(trow["state"], "claimed")

        # Invalid payload rolls back, logs tasks/<id>/validation.json, raises ValidationRejected
        bad_res = {"schema_version": "2.1", "task_id": tid, "attempt_id": att_id, "kind": "hunt"}
        with self.assertRaises(ValidationRejected) as ctx:
            self.queue.submit(att_id, bad_res, mode="in_session", run_dir=self.temp_dir)
        self.assertEqual(ctx.exception.exit_code, 4)
        self.assertTrue((self.temp_dir / "tasks" / tid / "validation.json").is_file())

        # Valid submission commits atomically (done + coverage + downstream verify enqueue)
        downstream = [{"task_key": "verify:c-1", "kind": "verify", "spec": _verify_spec("c-1")}]
        rec1 = self.queue.submit(
            att_id,
            valid_res,
            mode="in_session",
            run_dir=self.temp_dir,
            downstream_specs=downstream,
        )
        self.assertFalse(rec1.get("idempotent_replay", False))
        self.assertEqual(len(rec1["derived_task_ids"]), 1)

        # Exact same payload is idempotently replayed with zero new events
        rev_before = self.conn.execute("SELECT revision FROM runs WHERE run_id = ?", (self.run_id,)).fetchone()["revision"]
        rec2 = self.queue.submit(att_id, valid_res, mode="in_session", run_dir=self.temp_dir)
        self.assertTrue(rec2["idempotent_replay"])
        rev_after = self.conn.execute("SELECT revision FROM runs WHERE run_id = ?", (self.run_id,)).fetchone()["revision"]
        self.assertEqual(rev_before, rev_after)

        # Conflicting payload raises ContentConflictError and preserves original done projection
        conflict_res = _worker_result(tid, att_id, "hunt", cards_cited=["py-01"])
        with self.assertRaises(ContentConflictError) as conflict_ctx:
            self.queue.submit(att_id, conflict_res, mode="in_session", run_dir=self.temp_dir)
        self.assertEqual(conflict_ctx.exception.error_code, "CONTENT_CONFLICT")
        self.assertEqual(
            self.conn.execute("SELECT result_digest FROM attempts WHERE attempt_id = ?", (att_id,)).fetchone()["result_digest"],
            rec1["result_digest"],
        )

    def test_in_tx_callback_failure_rolls_back_whole_submission(self):
        """STR21-018 / SWR21-012⑥: a fan-out callback failure inside the
        submit transaction rolls back done + coverage + downstream enqueue --
        the attempt stays claimable and nothing tears."""
        tid = self.queue.enqueue(self.run_id, "hunt:u-tx", "hunt", _hunt_spec("u-tx"))
        offer = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir)
        att = offer["attempt_id"]
        downstream = [{"task_key": "verify:c-tx", "kind": "verify", "spec": _verify_spec("c-tx")}]
        valid = _worker_result(tid, att, "hunt")

        def _boom():
            raise RuntimeError("simulated fan-out crash inside the transaction")

        with self.assertRaises(RuntimeError):
            self.queue.submit(
                att, valid, mode="in_session", run_dir=self.temp_dir,
                downstream_specs=downstream, in_tx_callback=_boom,
            )
        # Nothing committed: task reclaimable, no done, no downstream task, no events advanced.
        trow = self.conn.execute("SELECT state FROM tasks WHERE task_id = ?", (tid,)).fetchone()
        self.assertEqual(trow["state"], "claimed")
        verify_row = self.conn.execute(
            "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND task_key = 'verify:c-tx'",
            (self.run_id,),
        ).fetchone()["cnt"]
        self.assertEqual(verify_row, 0)
        att_row = self.conn.execute(
            "SELECT status FROM attempts WHERE attempt_id = ?", (att,)
        ).fetchone()
        self.assertEqual(att_row["status"], "claimed")

        # The same attempt can be resubmitted successfully after the crash.
        receipt = self.queue.submit(
            att, valid, mode="in_session", run_dir=self.temp_dir,
            downstream_specs=downstream,
        )
        self.assertFalse(receipt.get("idempotent_replay", False))
        trow = self.conn.execute("SELECT state FROM tasks WHERE task_id = ?", (tid,)).fetchone()
        self.assertEqual(trow["state"], "done")
        verify_row = self.conn.execute(
            "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND task_key = 'verify:c-tx'",
            (self.run_id,),
        ).fetchone()["cnt"]
        self.assertEqual(verify_row, 1)

    def test_rejected_submissions_get_two_repair_rounds_then_requeue(self):
        """SDR21-013 / SWR21-012 ④: an in-session attempt gets ≤2 repair rounds;
        the 3rd rejection fails it as retryable (task requeued, budget released).
        Dry runs and callback-raised rejections are logged; dry runs do not count."""
        tid = self.queue.enqueue(self.run_id, "hunt:u-rep", "hunt", _hunt_spec("u-rep"))
        att = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir)["attempt_id"]
        bad = {"schema_version": "2.1", "task_id": tid, "attempt_id": att, "kind": "hunt"}
        val_path = self.temp_dir / "tasks" / tid / "validation.json"

        def _reject(payload, **kw):
            with self.assertRaises(ValidationRejected) as ctx:
                self.queue.submit(att, payload, mode="in_session", run_dir=self.temp_dir, **kw)
            return ctx.exception, json.loads(val_path.read_text(encoding="utf-8"))

        exc, log = _reject(bad)
        self.assertEqual((log["rejection_count"], log["repair_rounds_used"], log["requeued"]), (1, 0, False))
        exc, log = _reject(bad, dry_run=True)
        self.assertEqual(log["rejection_count"], 1, "dry runs must not consume repair rounds")

        def _schema_violation():
            raise ValidationRejected("finding record violates finding.schema.json", violations=[])

        exc, log = _reject(_worker_result(tid, att, "hunt"), in_tx_callback=_schema_violation)
        self.assertEqual((log["rejection_count"], log["requeued"]), (2, False))
        self.assertEqual(
            self.conn.execute("SELECT status FROM attempts WHERE attempt_id = ?", (att,)).fetchone()["status"],
            "claimed",
        )

        exc, log = _reject("{not json")
        self.assertEqual((log["rejection_count"], log["repair_rounds_used"], log["requeued"]), (3, 2, True))
        self.assertTrue(exc.details["repair_rounds_exhausted"])
        self.assertEqual(
            self.conn.execute("SELECT status FROM attempts WHERE attempt_id = ?", (att,)).fetchone()["status"],
            "failed",
        )
        self.assertEqual(
            self.conn.execute("SELECT state FROM tasks WHERE task_id = ?", (tid,)).fetchone()["state"],
            "failed",
        )
        failed = [e for e in self.store.get_events(self.run_id) if e["event_type"] == "attempt_failed"]
        self.assertEqual(len(failed), 1)
        self.assertTrue(failed[0]["payload"]["retryable"])
        self.assertEqual(failed[0]["payload"]["error_code"], "VALIDATION_REJECTED")
        self.assertEqual(self.store.replay_events(self.run_id)["tasks"][tid]["state"], "failed")

        # Requeued: a fresh attempt starts a new repair budget.
        att2 = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir)["attempt_id"]
        self.assertNotEqual(att2, att)
        bad2 = dict(bad, attempt_id=att2)
        with self.assertRaises(ValidationRejected):
            self.queue.submit(att2, bad2, mode="in_session", run_dir=self.temp_dir)
        log2 = json.loads(val_path.read_text(encoding="utf-8"))
        self.assertEqual((log2["attempt_id"], log2["rejection_count"]), (att2, 1))

    def test_enqueue_content_conflict_and_claim_blocked_when_paused(self):
        tid1 = self.queue.enqueue(self.run_id, "hunt:k1", "hunt", _hunt_spec("u-1"))
        # Same key + same spec is idempotent
        tid2 = self.queue.enqueue(self.run_id, "hunt:k1", "hunt", _hunt_spec("u-1"))
        self.assertEqual(tid1, tid2)
        # Same key + different spec raises CONTENT_CONFLICT
        with self.assertRaises(ContentConflictError):
            self.queue.enqueue(self.run_id, "hunt:k1", "hunt", _hunt_spec("u-other"))

        # Active -> paused blocks further claim
        self.store.transition_state(self.run_id, "active", "activated")
        self.store.transition_state(self.run_id, "paused", "user pause")
        with self.assertRaises(StateError):
            self.queue.claim(tid1, mode="driver")

    def test_artifact_atomic_publish_and_corruption_detection(self):
        mgr = ArtifactManager(self.temp_dir, self.conn)
        meta = mgr.publish_artifact(
            self.run_id, "report", "report/REPORT.md", b"# Final Report\n", report_generation_id=1, layer="B1"
        )
        self.assertEqual(mgr.read_published_bytes(self.run_id, meta["artifact_id"]), b"# Final Report\n")
        mgr.verify_artifacts(self.run_id)

        # Corrupt artifact file on disk -> detected
        (self.temp_dir / "report" / "REPORT.md").write_text("tampered", encoding="utf-8")
        with self.assertRaises(LedgerCorruptError):
            mgr.verify_artifacts(self.run_id)

    def test_artifact_layer_is_inferred_from_layered_path(self):
        mgr = ArtifactManager(self.temp_dir, self.conn)
        paths = {
            "plan/plan.json": "A",
            "tasks/task-1/packet.json": "A",
            "findings/finding-1/record.json": "A",
            "report/REPORT.md": "B1",
            "skill-review/portable.json": "B2",
        }
        for path in paths:
            mgr.publish_artifact(self.run_id, "test", path, b"{}")
        rows = self.conn.execute(
            "SELECT relative_path, layer FROM artifacts WHERE run_id = ?",
            (self.run_id,),
        ).fetchall()
        self.assertEqual({row["relative_path"]: row["layer"] for row in rows}, paths)
        # The RETURN VALUE carries the path-derived layer too (2026-12-11
        # external review: it used to return the raw None argument).
        derived = mgr.publish_artifact(self.run_id, "test", "tasks/task-2/usage.json", b"{}")
        self.assertEqual(derived["layer"], "A")
        explicit = mgr.publish_artifact(self.run_id, "test", "report/X.md", b"{}", layer="B1")
        self.assertEqual(explicit["layer"], "B1")

    def test_nullable_usage_validation_and_attempt_mismatch(self):
        u_ok = parse_usage(
            {
                "schema_version": "2.1",
                "attempt_id": "att-1",
                "dimension": "tokens",
                "availability": "unavailable",
                "value": None,
                "unit": "tokens",
                "source": "in_session",
                "reason": "no host telemetry",
            }
        )
        self.assertIsNone(u_ok.value)
        with self.assertRaises(InvalidInputError):
            parse_usage(
                {
                    "schema_version": "2.1",
                    "attempt_id": "att-1",
                    "dimension": "tokens",
                    "availability": "unavailable",
                    "value": 0,
                    "unit": "tokens",
                    "source": "in_session",
                    "reason": "cannot have value when unavailable",
                }
            )

        tid = self.queue.enqueue(self.run_id, "hunt:u-m", "hunt", _hunt_spec("u-m"))
        offer = self.queue.claim(tid, mode="driver")
        with self.assertRaises(ValidationRejected):
            self.queue.submit(
                offer["attempt_id"],
                _worker_result(tid, offer["attempt_id"]),
                usage_data={
                    "schema_version": "2.1",
                    "attempt_id": "wrong-attempt",
                    "dimension": "tokens",
                    "availability": "exact",
                    "value": 100,
                    "unit": "tokens",
                    "source": "driver",
                },
            )

    def test_reclaim_expired_attempts_and_superseded_stale_reject(self):
        tid = self.queue.enqueue(self.run_id, "hunt:u-exp", "hunt", _hunt_spec("u-exp"))
        # Driver claims have no lease timeout
        drv_offer = self.queue.claim(tid, mode="driver")
        self.assertEqual(self.queue.reclaim_expired_attempts(self.run_id), [])
        self.queue.fail_attempt(drv_offer["attempt_id"], "TIMEOUT", "host timed out", retryable=True)

        # Re-claim in_session with expired TTL
        sess_offer = self.queue.claim(tid, mode="in_session", run_dir=self.temp_dir, ttl_seconds=60)
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat()
        self.conn.execute("UPDATE attempts SET expires_at = ? WHERE attempt_id = ?", (past, sess_offer["attempt_id"]))
        reclaimed = self.queue.reclaim_expired_attempts(self.run_id)
        self.assertEqual(reclaimed, [sess_offer["attempt_id"]])

        # Late submit on expired/reclaimed attempt rejected as STALE_ATTEMPT
        with self.assertRaises(StaleAttemptError) as ctx:
            self.queue.submit(
                sess_offer["attempt_id"],
                _worker_result(tid, sess_offer["attempt_id"]),
                mode="in_session",
                run_dir=self.temp_dir,
            )
        self.assertEqual(ctx.exception.error_code, "STALE_ATTEMPT")

    def test_version_compatibility_rejects_v1_or_v3(self):
        self.assertEqual(check_version_compatibility(self.conn, self.run_id)["schema_version"], "2.1")
        self.conn.execute("UPDATE runs SET schema_version = '1.0' WHERE run_id = ?", (self.run_id,))
        with self.assertRaises(VersionMismatchError) as ctx:
            check_version_compatibility(self.conn, self.run_id)
        self.assertEqual(ctx.exception.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
