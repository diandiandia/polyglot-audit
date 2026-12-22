"""Stop-reason disambiguation for budget stops (O-04, run lessons).

A real run stopped dispatch while queued tasks remained and the driver
labeled the stop ``paused_or_blocked`` ("no cause recorded") even though the
cause WAS recorded: the tasks budget refused a HUNT claim because the
verification reserve floor (DSR-020 ``verify_reserve_ratio``) protected the
remaining units for verify work — the hunt-visible pool was empty while the
dimension as a whole still had room. The stop reason must say which budget
mechanism stopped dispatch:

- ``verification_reserve_exhausted``: a budget_exhausted event whose ledger
  reason names the verify protection, while the tasks dimension still has
  room for a non-hunt claim (the floor case, O-04);
- ``budget_exhausted``: the plain case — the refusal fired at available == 0,
  whatever the refused claim's kind was;
- ``paused_or_blocked``: stays reserved for stops with no recorded cause.

The disambiguation consumes the claim path's own budget_exhausted event
payload (dimension + reason, already recorded by task_queue.claim) plus the
budget summary — it never re-derives the refusal.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import AuditError  # noqa: E402
from auditkit.hosts.concurrency import ConcurrencyController  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"

# Each file carries two strong sink signals, so every file becomes a T1
# analyze-disposition hunt unit (DSR-056) and the queue is hunt-dominated —
# the shape that exposes the verify-reserve floor.
SIGNAL_FILE_TEMPLATE = (
    "import pickle\n\n\n"
    "def handle_payload_{i}(untrusted_payload):\n"
    "    obj = pickle.loads(untrusted_payload)\n"
    "    eval(user_expression)\n"
    "    return obj\n"
)


class _FakeAdapter:
    """Minimal host driver adapter stand-in (dispatch attributes only)."""

    max_retries = 2
    backoff_base = 0.01
    backoff_max = 0.05


class TestBudgetStopReason(unittest.TestCase):
    """Hunt claims refused by the verification reserve floor stop dispatch
    with an honest budget-class stop reason, not paused_or_blocked."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="budget-stop-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------- helpers
    def _target(self, n_files: int) -> Path:
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        for i in range(n_files):
            (target / "src" / f"mod_{i}.py").write_text(
                SIGNAL_FILE_TEMPLATE.format(i=i), encoding="utf-8"
            )
        return target

    def _config(
        self,
        target: Path,
        bucket_1_hunt: int,
        bucket_2_verify: int = 0,
        autosize: bool = True,
    ) -> dict:
        return {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": bucket_1_hunt,
                "bucket_2_verify": bucket_2_verify,
                "bucket_3_escalate": 0,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    @staticmethod
    def _worker_result(claim):
        """Synthetic worker output that submits every claim successfully."""
        kind = claim.get("kind") or (claim.get("spec") or {}).get("task_kind") or "hunt"
        records = []
        if kind == "recon":
            records = [{
                "schema_version": "2.1",
                "guard_id": "guard-shared",
                "status": "observed",
                "mechanism": "shared synthetic guard",
                "anchors": [],
                "applicability": "",
                "exceptions": [],
            }]
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": kind,
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": records,
            "overflow": [],
        }

    def _budget_exhausted_payloads(self, run_dir):
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'analysis_gap_recorded' "
                "AND payload_json LIKE '%budget_exhausted%'"
            ).fetchall()
        finally:
            conn.close()
        return [json.loads(r["payload_json"]) for r in rows]

    def _bucket_row(self, run_dir, dimension: str):
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            row = conn.execute(
                "SELECT limit_val, settled, reserved FROM budget_dimensions "
                "WHERE dimension = ?",
                (dimension,),
            ).fetchone()
        finally:
            conn.close()
        return dict(row)

    # ------------------------------------------------ the O-04 floor case
    def test_hunt_verify_reserve_floor_reports_budget_class_stop(self):
        """Dispatch stopped when bucket_1_hunt hits 0 while bucket_2_verify still
        has room is labeled verification_reserve_exhausted — never paused_or_blocked."""
        target = self._target(6)
        config = self._config(target, bucket_1_hunt=1, bucket_2_verify=2, autosize=False)
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)

        summary = self.app.run_dispatch_loop(
            run_id, run_dir, self._worker_result,
            adapter=_FakeAdapter(),
            controller=ConcurrencyController(initial=2, maximum=2),
        )

        queued = self._queued_count(run_dir)
        self.assertGreater(queued, 0, "scenario must stop with hunt work remaining")
        b1_row = self._bucket_row(run_dir, "bucket_1_hunt")
        b2_row = self._bucket_row(run_dir, "bucket_2_verify")
        self.assertEqual(b1_row["limit_val"] - (b1_row["settled"] + b1_row["reserved"]), 0)
        self.assertGreater(b2_row["limit_val"] - (b2_row["settled"] + b2_row["reserved"]), 0)
        self.assertEqual(
            summary["stop_reason"], "verification_reserve_exhausted",
            f"floor stop must not be mislabeled; summary={summary}",
        )

    # ------------------------------------------------ the plain case
    def test_spent_budget_still_reports_budget_exhausted(self):
        """When both bucket_1_hunt and bucket_2_verify reach 0, stop stays budget_exhausted."""
        target = self._target(4)
        config = self._config(target, bucket_1_hunt=1, bucket_2_verify=0, autosize=False)
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)

        summary = self.app.run_dispatch_loop(
            run_id, run_dir, self._worker_result, adapter=_FakeAdapter(),
        )

        b1_row = self._bucket_row(run_dir, "bucket_1_hunt")
        b2_row = self._bucket_row(run_dir, "bucket_2_verify")
        self.assertEqual(b1_row["limit_val"] - (b1_row["settled"] + b1_row["reserved"]), 0)
        self.assertEqual(b2_row["limit_val"] - (b2_row["settled"] + b2_row["reserved"]), 0)
        self.assertEqual(summary["stop_reason"], "budget_exhausted")

    # ------------------------------------------------ the no-cause case
    def test_pause_stop_without_budget_events_stays_paused_or_blocked(self):
        """Without a recorded cause (paused run), the stop reason stays
        paused_or_blocked — the new floor label must not over-reach."""
        target = self._target(2)
        config = self._config(target, bucket_1_hunt=30, bucket_2_verify=30)
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)
        self.app.pause(run_id, run_dir, reason="stop-reason disambiguation test")

        summary = self.app.run_dispatch_loop(
            run_id, run_dir, self._worker_result, adapter=_FakeAdapter(),
        )
        self.assertEqual(summary["batches"], 0)
        self.assertEqual(summary["stop_reason"], "paused_or_blocked")
        self.assertEqual(self._budget_exhausted_payloads(run_dir), [])

    def _queued_count(self, run_dir) -> int:
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            return conn.execute(
                "SELECT count(*) AS c FROM tasks WHERE state IN ('pending', 'failed', 'queued')"
            ).fetchone()["c"]
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()


class TestDispatchEnvelopeObservability(unittest.TestCase):
    """RUN-LESSONS 4run (L1/L4): a stalled dispatch envelope must disclose
    *why* it stalled — ``hunt_throttled_verify_starved`` when the calibrated
    backpressure flag is on with only Hunt work queued, plus a ``blocked_on``
    snapshot (pending kinds + bucket remainings) — and must classify this
    session's ``attempt_failed`` events into a ``failure_reasons`` histogram
    instead of a bare ``failed: N`` counter."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="envelope-observability-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------- helpers
    def _target(self, n_files: int) -> Path:
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        for i in range(n_files):
            (target / "src" / f"mod_{i}.py").write_text(
                SIGNAL_FILE_TEMPLATE.format(i=i), encoding="utf-8"
            )
        return target

    def _config(self, target: Path, bucket_1_hunt: int, bucket_2_verify: int) -> dict:
        return {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": bucket_1_hunt,
                "bucket_2_verify": bucket_2_verify,
                "bucket_3_escalate": 0,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def _prepare_active(self, bucket_1_hunt: int, bucket_2_verify: int, n_files: int = 3):
        target = self._target(n_files)
        config = self._config(target, bucket_1_hunt, bucket_2_verify)
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)
        return run_id, run_dir

    def _set_throttle_flag(self, run_dir, enabled: bool) -> None:
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            conn.execute(
                "UPDATE budget_dimensions SET metadata_json = ? WHERE dimension = 'bucket_2_verify'",
                (json.dumps({"throttle_hunt": enabled}),),
            )
        finally:
            conn.close()

    def _insert_pending_verify_task(self, run_dir, run_id: str) -> None:
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            conn.execute(
                "INSERT INTO tasks (task_id, run_id, task_key, kind, bucket_id, state, "
                "priority, generation, spec_digest, spec_json) VALUES "
                "(?, ?, ?, 'verify', 'bucket_2_verify', 'pending', 30, 1, 'digest-x', '{}')",
                (f"task-test-verify-{run_id[-6:]}", run_id, f"verify:test:{run_id[-6:]}"),
            )
        finally:
            conn.close()

    # ------------------------------------------------- honest stop labels
    def test_throttled_hunt_only_stop_reports_hunt_throttled_verify_starved(self):
        """Backpressure flag on + only Hunt queued -> causeful stop reason,
        not the causeless paused_or_blocked (RUN-LESSONS 4run L1)."""
        run_id, run_dir = self._prepare_active(bucket_1_hunt=5, bucket_2_verify=5)
        self._set_throttle_flag(run_dir, True)
        self.assertEqual(
            self.app._dispatch_stop_reason(run_id, run_dir),
            "hunt_throttled_verify_starved",
        )
        # Flag cleared -> the label must not stick (no over-reach).
        self._set_throttle_flag(run_dir, False)
        self.assertEqual(
            self.app._dispatch_stop_reason(run_id, run_dir),
            "paused_or_blocked",
        )

    def test_throttled_label_requires_verify_starved_not_mere_throttle(self):
        """Backpressure flag on but Verify work still queued -> the throttle
        alone must not claim starvation (pending Verify drains first by
        dispatch priority)."""
        run_id, run_dir = self._prepare_active(bucket_1_hunt=5, bucket_2_verify=5)
        self._set_throttle_flag(run_dir, True)
        self._insert_pending_verify_task(run_dir, run_id)
        self.assertEqual(
            self.app._dispatch_stop_reason(run_id, run_dir),
            "paused_or_blocked",
            "throttle without Verify starvation must stay unlabeled",
        )

    # --------------------------------------------------- blocked_on snapshot
    def test_stall_envelope_discloses_blocked_on(self):
        """A stalled dispatch (paused run, work queued) exposes blocked_on with
        pending composition, bucket remainings, and the throttle flag."""
        target = self._target(2)
        config = self._config(target, bucket_1_hunt=30, bucket_2_verify=30)
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)
        self.app.pause(run_id, run_dir, reason="blocked_on disclosure test")

        summary = self.app.run_dispatch_loop(
            run_id, run_dir, TestBudgetStopReason._worker_result, adapter=_FakeAdapter(),
        )
        blocked = summary.get("blocked_on")
        self.assertIsInstance(blocked, dict, f"stall must disclose blocked_on; summary={summary}")
        self.assertGreater(blocked["pending_tasks"], 0)
        self.assertGreaterEqual(blocked["bucket_1_hunt_remaining"], 0)
        self.assertGreaterEqual(blocked["bucket_2_verify_remaining"], 0)
        self.assertGreaterEqual(blocked["bucket_3_escalate_remaining"], 0)
        self.assertFalse(blocked["hunt_throttled"])
        self.assertTrue(blocked.get("pending_kinds"))

    def test_drained_envelope_omits_blocked_on(self):
        """queue_drained is not a stall: blocked_on must stay absent."""
        run_id, run_dir = self._prepare_active(bucket_1_hunt=40, bucket_2_verify=40, n_files=1)
        summary = self.app.run_dispatch_loop(
            run_id, run_dir, TestBudgetStopReason._worker_result, adapter=_FakeAdapter(),
        )
        self.assertEqual(summary["stop_reason"], "queue_drained")
        self.assertNotIn("blocked_on", summary)

    # ------------------------------------------------ failure histogram
    def test_failure_reasons_histogram_classifies_session_failures(self):
        """attempt_failed events raised during THIS dispatch session are
        classified into failure_reasons; rate-limited failures surface as
        rate_limited, not an opaque failed counter (RUN-LESSONS 4run L4)."""
        run_id, run_dir = self._prepare_active(bucket_1_hunt=40, bucket_2_verify=40, n_files=3)

        def failing_worker(claim):
            raise AuditError(
                "Claude rate limited: 429 [1302]您的账户已达到速率限制",
                error_code="HOST_FAILURE",
                retryable=False,
            )

        summary = self.app.run_dispatch_loop(
            run_id, run_dir, failing_worker, adapter=_FakeAdapter(),
        )
        self.assertGreater(summary["failed"], 0)
        self.assertEqual(
            summary.get("failure_reasons", {}).get("rate_limited"), summary["failed"],
            f"every failure this session was rate-limited; summary={summary}",
        )


class TestThrottledStarveKindStrictness(unittest.TestCase):
    """Self-review follow-up: starvation requires HUNT-kind work queued — a
    recon-only queue with the flag on must NOT claim hunt starvation (the
    flag cannot legitimately be on before calibration consumed recon, and the
    label must name the true blocker)."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="throttle-kind-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_recon_only_queue_with_flag_is_not_hunt_starved(self):
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "mod.py").write_text(
            SIGNAL_FILE_TEMPLATE.format(i=0), encoding="utf-8"
        )
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 5, "bucket_2_verify": 5, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id, run_dir = prep["run_id"], Path(config["run_dir"])
        self.app.activate(run_id, run_dir)

        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            conn.execute(
                "UPDATE budget_dimensions SET metadata_json = ? WHERE dimension = 'bucket_2_verify'",
                (json.dumps({"throttle_hunt": True}),),
            )
            # Keep only a recon task queued: flip every non-recon task to done.
            conn.execute(
                "UPDATE tasks SET state = 'done' WHERE run_id = ? AND kind != 'recon'",
                (run_id,),
            )
        finally:
            conn.close()

        self.assertEqual(
            self.app._dispatch_stop_reason(run_id, run_dir),
            "paused_or_blocked",
            "recon-only stall must not be mislabeled as hunt starvation",
        )
