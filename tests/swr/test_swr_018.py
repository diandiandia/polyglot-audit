"""SWR-018 acceptance tests: event store, atomic claim, generation, expiry, dedup, recovery.

验收准则原文 (docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2):
| SWR-018 | SR-018 -> SD-06 | P1 / SWR-025 | 实现事件库、原子 claim、generation、过期、去重与恢复；
  并发重复领取、崩溃、提交重放和迟到结果测试均保持不变量。 |

上游系统需求 (SYSTEM_REQUIREMENTS.md §2):
| SR-018 | 在中断、重复提交、并发领取、延迟提交、驱动切换及进程崩溃后保持状态一致，
  不重复接受同一任务的有效结果。验收：故障注入和并发测试证明原子状态变迁、过期尝试被拒绝、
  恢复后可审计对账。 |

绑定实现: ledger/task_queue.py (DSR-017/018/019), ledger/event_store.py (DSR-016),
ledger/db.py (DSR-016)。
"""

import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.contracts.errors import (  # noqa: E402
    ContentConflictError,
    StaleAttemptError,
)
from auditkit.ledger.budget import BudgetLedger  # noqa: E402
from auditkit.ledger.db import get_db_connection, init_database  # noqa: E402
from auditkit.ledger.event_store import EventStore  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402

NUM_RACERS = 8

_RUN_INSERT = """
INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version,
                  knowledge_version, config_ref, revision, created_at, updated_at)
VALUES (?, 'snp-018', 'active', '2.1', '2.1.0', '2.0', 'config.json', 0,
        '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
"""


def _hunt_spec(uid: str) -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "hunt",
        "snapshot_id": "snp-018",
        "unit": {
            "schema_version": "2.1",
            "unit_id": uid,
            "snapshot_id": "snp-018",
            "language": "python",
            "component": "default",
            "disposition": "deep_audit",
            "tier": "T1",
            "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}],
            "estimated_tokens": 10,
        },
    }


def _worker_result(claim: dict, note: str = "") -> dict:
    cov = []
    if note:
        cov = [{
            "schema_version": "2.1",
            "snapshot_id": "snp-018",
            "unit_id": note,
            "dimension": "observed_read",
            "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}],
        }]
    return {
        "schema_version": "2.1",
        "task_id": claim["task_id"],
        "attempt_id": claim["attempt_id"],
        "kind": "hunt",
        "cards_cited": ["other:unit-test"],
        "coverage": cov,
        "records": [],
        "overflow": [],
    }


class TestSWR018(unittest.TestCase):
    """并发重复领取、崩溃恢复、提交重放、迟到结果与 generation 单调不变量。"""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="swr-018-"))
        self.db_path = self.temp_dir / "events.db"
        self.run_dir = self.temp_dir / "run"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        init_database(self.db_path)
        conn = get_db_connection(self.db_path)
        self.run_id = "run-swr-018"
        conn.execute(_RUN_INSERT, (self.run_id,))
        BudgetLedger(conn).set_budget(self.run_id, "bucket_1_hunt", "enforced", 20, unit="tasks")
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------ helpers
    def _connect(self):
        return get_db_connection(self.db_path)

    def _race(self, worker_fn, n=NUM_RACERS):
        """Run worker_fn(conn, idx) concurrently in n threads, one connection each."""
        barrier = threading.Barrier(n)
        results = [None] * n
        errors = [None] * n

        def wrapper(idx):
            conn = self._connect()
            try:
                barrier.wait(timeout=15)
                results[idx] = worker_fn(conn, idx)
            except Exception as e:  # noqa: BLE001 - collected for assertions
                errors[idx] = e
            finally:
                conn.close()

        threads = [threading.Thread(target=wrapper, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        return results, errors

    def _events(self, conn, event_type):
        rows = conn.execute(
            "SELECT revision, payload_json FROM events WHERE event_type = ? AND run_id = ? "
            "ORDER BY revision",
            (event_type, self.run_id),
        ).fetchall()
        import json

        return [(r["revision"], json.loads(r["payload_json"])) for r in rows]

    # ------------------------------------------------- 并发重复领取不变量
    def test_concurrent_duplicate_claim_single_winner_invariants(self):
        """8 个 worker 各持独立连接争抢同一任务：至多一次领取成功，且事件投影、
        attempts 表与 generation 全部自洽（原子状态变迁）。"""
        setup = self._connect()
        queue = TaskQueue(setup)
        task_id = queue.enqueue(self.run_id, "hunt:unit-1", "hunt", _hunt_spec("unit-1"))
        setup.commit()
        setup.close()

        results, errors = self._race(
            lambda conn, idx: TaskQueue(conn).next_batch(
                self.run_id, limit=1, mode="driver"
            )
        )

        for i, e in enumerate(errors):
            self.assertIsNone(e, f"racer {i} raised unexpected error: {e}")
        winners = [r for r in results if r]
        self.assertEqual(len(winners), 1, f"exactly one claim may win, got {len(winners)}")

        conn = self._connect()
        try:
            # Invariant 1: exactly one attempt row, task claimed exactly once.
            self.assertEqual(
                conn.execute("SELECT count(*) c FROM attempts").fetchone()["c"], 1
            )
            row = conn.execute(
                "SELECT state, generation FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            self.assertEqual(row["state"], "claimed")
            self.assertEqual(row["generation"], 1)

            # Invariant 2: exactly one attempt_claimed event in the audit log.
            claimed_events = self._events(conn, "attempt_claimed")
            self.assertEqual(len(claimed_events), 1)
            self.assertEqual(claimed_events[0][1]["task_id"], task_id)
            self.assertEqual(claimed_events[0][1]["generation"], 1)

            # Invariant 3: event-store projection reconciles with the ledger.
            projection = EventStore(conn).replay_events(self.run_id)
            self.assertEqual(projection["tasks"][task_id]["state"], "claimed")
            self.assertEqual(projection["revision"], 2)
        finally:
            conn.close()

    # ----------------------------------------------------- 崩溃后恢复对账
    def test_crash_recovery_reclaim_reconciles_and_rejects_late_result(self):
        """进程崩溃（租约过期后重开连接恢复）：reclaim 把任务归队、
        释放预留；旧 attempt 的迟到提交被拒绝；恢复后事件投影可审计对账。"""
        # Phase 1: claim on one connection, then "crash" (close without submit).
        setup = self._connect()
        queue = TaskQueue(setup)
        task_id = queue.enqueue(self.run_id, "hunt:unit-2", "hunt", _hunt_spec("unit-2"))
        setup.commit()
        claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]
        setup.close()  # crash: the lease and its worker vanish

        # Phase 2: recovery opens a fresh connection; the lease is expired.
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE attempts SET expires_at = '2000-01-01T00:00:00+00:00' "
                "WHERE attempt_id = ?",
                (claim["attempt_id"],),
            )
            conn.commit()

            queue2 = TaskQueue(conn)
            reclaimed = queue2.reclaim_expired_attempts(self.run_id)
            self.assertEqual(reclaimed, [claim["attempt_id"]])

            # Late result from the crashed worker must be rejected.
            with self.assertRaises(StaleAttemptError):
                queue2.submit(
                    claim["attempt_id"],
                    _worker_result(claim),
                    run_dir=self.run_dir,
                )

            # The rejected late result left no trace: no result digest, not done.
            att = conn.execute(
                "SELECT status, result_digest FROM attempts WHERE attempt_id = ?",
                (claim["attempt_id"],),
            ).fetchone()
            self.assertEqual(att["status"], "expired")
            self.assertIsNone(att["result_digest"])
            task = conn.execute(
                "SELECT state, generation FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            self.assertEqual(task["state"], "pending")

            # Recovery reconciles: projection stays consistent. Since the
            # attempt_released event (2026-12-05 fix) the released claim replays
            # as `pending` -- a ghost `claimed` with only an `expired` attempt
            # was the pre-fix defect.
            projection = EventStore(conn).replay_events(self.run_id)
            self.assertEqual(projection["tasks"][task_id]["state"], "pending")

            # Phase 3: the task is re-dispatchable at a strictly higher generation.
            claims2 = queue2.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)
            self.assertEqual(len(claims2), 1)
            self.assertGreater(claims2[0]["generation"], claim["generation"])
            self.assertNotEqual(claims2[0]["attempt_id"], claim["attempt_id"])

            # A second reclaim with no expired leases is a no-op.
            self.assertEqual(queue2.reclaim_expired_attempts(self.run_id), [])
        finally:
            conn.close()

    # ------------------------------------------------------- 提交重放不变量
    def test_submit_replay_returns_original_receipt_without_double_settlement(self):
        """同代同 digest 的重放返回原回执；事件、用量记录与预算结算都只计一次。"""
        conn = self._connect()
        try:
            queue = TaskQueue(conn)
            queue.enqueue(self.run_id, "hunt:unit-3", "hunt", _hunt_spec("unit-3"))
            conn.commit()
            claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]

            usage = {
                "schema_version": "2.1",
                "attempt_id": claim["attempt_id"],
                "dimension": "tokens",
                "availability": "exact",
                "value": 7,
                "unit": "tokens",
                "source": "host_cli_report",
            }
            payload = _worker_result(claim)
            first = queue.submit(
                claim["attempt_id"],
                payload,
                run_dir=self.run_dir,
                usage_data=usage,
            )
            self.assertEqual(first["attempt_id"], claim["attempt_id"])

            replay = queue.submit(
                claim["attempt_id"],
                payload,
                run_dir=self.run_dir,
                usage_data=usage,
            )
            self.assertTrue(replay["replayed"])
            self.assertEqual(replay["result_digest"], first["result_digest"])

            # Same attempt + different payload must conflict, not overwrite.
            with self.assertRaises(ContentConflictError):
                queue.submit(
                    claim["attempt_id"],
                    _worker_result(claim, note="unit-3"),
                    run_dir=self.run_dir,
                )

            # Exactly one submission event, one usage record, one bucket settlement.
            submitted = self._events(conn, "attempt_submitted")
            self.assertEqual(len(submitted), 1)
            self.assertEqual(conn.execute("SELECT count(*) c FROM usage_records").fetchone()["c"], 1)
            budget_row = conn.execute(
                "SELECT settled, reserved FROM budget_dimensions WHERE run_id = ? AND dimension = 'bucket_1_hunt'",
                (self.run_id,),
            ).fetchone()
            self.assertEqual(budget_row["settled"], 1, "settlement must be counted exactly once")
            self.assertEqual(budget_row["reserved"], 0)

            att = conn.execute(
                "SELECT receipt_json, result_digest FROM attempts WHERE attempt_id = ?",
                (claim["attempt_id"],),
            ).fetchone()
            self.assertEqual(json.loads(att["receipt_json"])["result_digest"], first["result_digest"])
        finally:
            conn.close()

    # ------------------------------------------------------- 迟到结果拒绝
    def test_late_result_rejected_for_wrong_token_and_stale_generation(self):
        """过期/被替换的凭据不能产生结果：错 token、旧 generation、旧 attempt
        全部拒绝，且 ledger 中无 result、任务未完成（不重复接受同一任务的结果）。"""
        conn = self._connect()
        try:
            queue = TaskQueue(conn)
            task_id = queue.enqueue(self.run_id, "hunt:unit-4", "hunt", _hunt_spec("unit-4"))
            conn.commit()
            claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]

            # a) Wrong token.
            with self.assertRaises(StaleAttemptError):
                queue.submit(
                    claim["attempt_id"],
                    _worker_result(claim),
                    claim_token="forged-token",
                )

            # b) Stale generation: task released via release_claim, then new claim.
            queue.release_claim(claim["attempt_id"])
            new_claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]
            self.assertGreater(new_claim["generation"], claim["generation"])
            with self.assertRaises(StaleAttemptError):
                queue.submit(
                    claim["attempt_id"],
                    _worker_result(claim),
                    run_dir=self.run_dir,
                )

            # Invariant: no result was recorded for either rejected submission.
            rows = conn.execute(
                "SELECT count(*) c FROM attempts WHERE result_digest IS NOT NULL"
            ).fetchone()
            self.assertEqual(rows["c"], 0)
            task = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            self.assertEqual(task["state"], "claimed")  # held by the live new claim
        finally:
            conn.close()

    # ------------------------------------------------------ generation 单调
    def test_generation_strictly_monotonic_across_recovery_cycles(self):
        """三次崩溃-恢复循环：generation 严格单调递增，(task_id, generation) 唯一。"""
        conn = self._connect()
        try:
            queue = TaskQueue(conn)
            task_id = queue.enqueue(self.run_id, "hunt:unit-5", "hunt", _hunt_spec("unit-5"))
            conn.commit()
            seen_generations = []
            seen_tokens = set()

            for _cycle in range(3):
                claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]
                seen_generations.append(claim["generation"])
                claim_payload = __import__("json").loads(
                    (self.run_dir / claim["claim_path"]).read_text(encoding="utf-8")
                )
                seen_tokens.add(claim_payload["claim_token"])

                conn.execute(
                    "UPDATE attempts SET expires_at = '2000-01-01T00:00:00+00:00' "
                    "WHERE attempt_id = ?",
                    (claim["attempt_id"],),
                )
                conn.commit()
                reclaimed = queue.reclaim_expired_attempts(self.run_id)
                self.assertEqual(reclaimed, [claim["attempt_id"]])

            self.assertEqual(seen_generations, [1, 2, 3], "generation must increase strictly")
            self.assertEqual(len(seen_tokens), 3, "each attempt must carry a fresh claim token")
            gens = [
                r["generation"]
                for r in conn.execute(
                    "SELECT generation FROM attempts WHERE task_id = ? ORDER BY generation",
                    (task_id,),
                ).fetchall()
            ]
            self.assertEqual(gens, [1, 2, 3])
            digests = conn.execute(
                "SELECT count(DISTINCT token_digest) c FROM attempts WHERE task_id = ?",
                (task_id,),
            ).fetchone()["c"]
            self.assertEqual(digests, 3)
        finally:
            conn.close()

    # ---------------------------------------------------------- 入队去重
    def test_enqueue_dedup_same_spec_and_conflict_on_different_spec(self):
        """同 key 同 spec 幂等返回同一 task_id；同 key 不同 spec 显式冲突。"""
        conn = self._connect()
        try:
            queue = TaskQueue(conn)
            spec = _hunt_spec("unit-6")
            t1 = queue.enqueue(self.run_id, "hunt:unit-6", "hunt", dict(spec))
            t2 = queue.enqueue(self.run_id, "hunt:unit-6", "hunt", dict(spec))
            self.assertEqual(t1, t2)
            self.assertEqual(
                conn.execute("SELECT count(*) c FROM tasks WHERE run_id = ?", (self.run_id,)).fetchone()["c"],
                1,
            )
            with self.assertRaises(ContentConflictError):
                queue.enqueue(self.run_id, "hunt:unit-6", "hunt", _hunt_spec("unit-6-different"))

            claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]
            queue.submit(
                claim["attempt_id"],
                _worker_result(claim),
                run_dir=self.run_dir,
            )
            t3 = queue.enqueue(self.run_id, "hunt:unit-6", "hunt", dict(spec))
            self.assertEqual(t3, t1)
            self.assertEqual(queue.next_batch(self.run_id, limit=5), [])
        finally:
            conn.close()

    # ------------------------------------------------------ 事件库不变量
    def test_event_store_replay_projection_after_full_lifecycle(self):
        """完整生命周期（入队/领取/提交）后：重放投影与持久化账本一致。"""
        conn = self._connect()
        try:
            queue = TaskQueue(conn)
            task_id = queue.enqueue(self.run_id, "hunt:unit-7", "hunt", _hunt_spec("unit-7"))
            conn.commit()
            claim = queue.next_batch(self.run_id, limit=1, mode="in_session", run_dir=self.run_dir)[0]
            queue.submit(
                claim["attempt_id"],
                _worker_result(claim),
                run_dir=self.run_dir,
            )

            projection = EventStore(conn).replay_events(self.run_id)
            self.assertEqual(projection["tasks"][task_id]["state"], "done")
            self.assertEqual(projection["revision"], 3)

            # Events are append-only: revisions have no gaps and are unique.
            revisions = [
                r["revision"]
                for r in conn.execute(
                    "SELECT revision FROM events WHERE run_id = ? ORDER BY revision",
                    (self.run_id,),
                ).fetchall()
            ]
            self.assertEqual(revisions, list(range(1, len(revisions) + 1)))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
