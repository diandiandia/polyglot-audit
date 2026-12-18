"""SWR-019 acceptance tests: budget modes, transactional reservation, and settlement.

验收准则原文 (docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2):
| SWR-019 | SR-019 -> SD-07 | P1 / SWR-018、SWR-023 | 实现预算模式、事务预留与结算；
  模拟并发、重试、失联及缺失用量，无法约束的维度禁止硬模式或明确降级。 |

上游系统需求 (SYSTEM_REQUIREMENTS.md §2):
| SR-019 | 预算须可在派发前预留，并对不可度量或不可强制的预算维度诚实降级。验收：
  多并发及重试下可强制预算不超上限；无可靠用量/限额时不能称 token 或费用为硬上限，
  需阻止该模式或经同意切换到可执行的任务/时间限额。 |

绑定实现: ledger/budget.py (DSR-020/033/066), ledger/task_queue.py (DSR-020/064/065),
hosts/probes.py:probe_single_call_budget (DSR-005)。
"""

import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.contracts.errors import BudgetExhaustedError  # noqa: E402
from auditkit.hosts import probes  # noqa: E402
from auditkit.ledger.budget import BudgetLedger  # noqa: E402
from auditkit.ledger.db import get_db_connection, init_database  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402

NUM_RACERS = 8

_RUN_INSERT = """
INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version,
                  knowledge_version, config_ref, revision, created_at, updated_at)
VALUES (?, 'snp-019', 'active', '2.1', '2.1.0', '2.0', 'config.json', 0,
        '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
"""


def _hunt_spec(uid: str) -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "hunt",
        "snapshot_id": "snp-019",
        "unit": {
            "schema_version": "2.1",
            "unit_id": uid,
            "snapshot_id": "snp-019",
            "language": "python",
            "component": "default",
            "disposition": "deep_audit",
            "tier": "T1",
            "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}],
            "estimated_tokens": 10,
        },
    }


def _verify_spec(cid: str) -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "verify",
        "role": "verify",
        "verify_task_id": f"vt-{cid}",
        "candidate_id": cid,
        "output_contract": "Verify reachability",
        "requires_new_attempt": True,
        "input": {"candidate": {"candidate_id": cid}},
    }


def _worker_result(claim: dict) -> dict:
    return {
        "schema_version": "2.1",
        "task_id": claim["task_id"],
        "attempt_id": claim["attempt_id"],
        "kind": claim["kind"],
        "cards_cited": ["other:unit-test"],
        "coverage": [],
        "records": [],
        "overflow": [],
    }


class TestSWR019(unittest.TestCase):
    """并发预留、重试预留、失联保留、缺失用量与诚实降级矩阵。"""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="swr-019-"))
        self.db_path = self.temp_dir / "events.db"
        self.run_dir = self.temp_dir / "run"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        init_database(self.db_path)
        conn = get_db_connection(self.db_path)
        self.run_id = "run-swr-019"
        conn.execute(_RUN_INSERT, (self.run_id,))
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _connect(self):
        return get_db_connection(self.db_path)

    def _budget_row(self, conn, dimension):
        return conn.execute(
            "SELECT mode, limit_val, settled, reserved FROM budget_dimensions "
            "WHERE run_id = ? AND dimension = ?",
            (self.run_id, dimension),
        ).fetchone()

    def _usage(self, attempt_id, availability, value=None, dimension="tokens", source="host_cli_report"):
        data = {
            "schema_version": "2.1",
            "attempt_id": attempt_id,
            "dimension": dimension,
            "availability": availability,
            "unit": dimension,
            "source": source,
        }
        if value is not None:
            data["value"] = value
        if availability == "unavailable":
            data["reason"] = "host process lost before usage was reported"
        return data

    def _claim_one(self, queue, key):
        task_id = queue.enqueue(self.run_id, key, "hunt", _hunt_spec(key))
        claim = queue.next_batch(self.run_id, limit=1, mode="driver")[0]
        return task_id, claim

    # ------------------------------------------------- 并发预留竞争
    def test_concurrent_reserve_last_unit_exactly_one_winner(self):
        """8 个并发 reserver 争抢最后 1 个额度：恰一成功，其余 BudgetExhausted；
        事后账本满足 settled+reserved ≤ limit 的硬不变量。"""
        conn = self._connect()
        BudgetLedger(conn).set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=1, unit="tasks")
        conn.commit()
        conn.close()

        barrier = threading.Barrier(NUM_RACERS)
        results = [None] * NUM_RACERS
        errors = [None] * NUM_RACERS

        def worker(idx):
            c = self._connect()
            try:
                barrier.wait(timeout=15)
                BudgetLedger(c).reserve(self.run_id, "bucket_1_hunt", f"att-race-{idx}", 1)
                results[idx] = True
            except Exception as e:  # noqa: BLE001 - collected for assertions
                errors[idx] = e
            finally:
                c.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(NUM_RACERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)

        successes = sum(1 for r in results if r)
        exhausted = sum(1 for e in errors if isinstance(e, BudgetExhaustedError))
        self.assertEqual(successes, 1, "exactly one reserver may win the last unit")
        self.assertEqual(exhausted, NUM_RACERS - 1)
        for _i, e in enumerate(errors):
            if e is not None:
                self.assertIsInstance(e, BudgetExhaustedError)

        conn = self._connect()
        try:
            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertLessEqual(row["settled"] + row["reserved"], row["limit_val"])
            self.assertEqual(row["reserved"], 1)
            self.assertEqual(
                conn.execute(
                    "SELECT count(*) c FROM reservations WHERE state = 'reserved'"
                ).fetchone()["c"],
                1,
            )
        finally:
            conn.close()

    # ------------------------------------------------------- 重试再次预留
    def test_retryable_failure_requeues_with_fresh_reservation_within_limit(self):
        """可重试失败释放旧预留并归队；重新领取以新 attempt 新预留再次占用；
        全程 reserved+settled 不超上限；终止失败隔离并结算保留额。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=2, unit="tasks")
            queue = TaskQueue(conn)
            conn.commit()

            _, c1 = self._claim_one(queue, "hunt:r1")
            _, c2 = self._claim_one(queue, "hunt:r2")
            self.assertEqual(self._budget_row(conn, "bucket_1_hunt")["reserved"], 2)

            # First retryable failure: reservation released, task state = 'failed' (requeueable).
            queue.fail_attempt(
                c1["attempt_id"], "HOST_FAILURE", "transient host error", retryable=True
            )
            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertEqual(row["reserved"], 1, "failed attempt must release its reservation")

            # Re-claim: a NEW attempt with a fresh reservation, still within limit.
            claims = queue.next_batch(self.run_id, limit=1, mode="driver")
            self.assertEqual(len(claims), 1)
            self.assertEqual(claims[0]["task_id"], c1["task_id"])
            self.assertNotEqual(claims[0]["attempt_id"], c1["attempt_id"])
            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertLessEqual(row["settled"] + row["reserved"], row["limit_val"])
            self.assertEqual(row["reserved"], 2)

            # Quarantine permanently after retry limit exhausted.
            c3 = claims[0]
            queue.fail_attempt(
                c3["attempt_id"], "HOST_FAILURE", "permanent failure",
                retryable=False, quarantine=True,
            )
            state = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (c1["task_id"],)
            ).fetchone()["state"]
            self.assertEqual(state, "quarantined")
            failed_evs = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'attempt_failed' AND run_id = ?",
                (self.run_id,),
            ).fetchall()
            self.assertGreaterEqual(len(failed_evs), 2)
        finally:
            conn.close()

    # --------------------------------------------------------- 失联保留
    def test_unavailable_usage_settlement_keeps_reserved_amount(self):
        """失联（usage=unavailable）结算不得释放预留：保留量转入 settled，
        usage_records 可得性如实标 unavailable，值保持 null。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=5, unit="tasks")
            queue = TaskQueue(conn)
            conn.commit()

            _, claim = self._claim_one(queue, "hunt:lost")
            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertEqual(row["reserved"], 1)

            queue.submit(
                claim["attempt_id"],
                _worker_result(claim),
                usage_data=self._usage(claim["attempt_id"], "unavailable"),
            )

            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertEqual(row["reserved"], 0)
            self.assertEqual(
                row["settled"], 1,
                "unavailable usage must settle the reserved amount, never release it",
            )

            stored = conn.execute(
                "SELECT value, availability, reason, source FROM usage_records WHERE attempt_id = ?",
                (claim["attempt_id"],),
            ).fetchone()
            self.assertIsNotNone(stored)
            self.assertIsNone(stored["value"])
            self.assertEqual(stored["availability"], "unavailable")
            self.assertEqual(stored["source"], "host_cli_report")
            self.assertTrue(stored["reason"])

            # Losing the worker still consumed capacity: only 4 units remain.
            with self.assertRaises(BudgetExhaustedError):
                for i in range(5):
                    ledger.reserve(self.run_id, "bucket_1_hunt", f"att-after-lost-{i}", 1)
        finally:
            conn.close()

    # ------------------------------------------------------- 缺失用量不当零
    def test_missing_usage_never_treated_as_zero(self):
        """提交不带任何用量对象：桶配额扣减 1，usage_records 显式标 unavailable 与 null，
        不造 '0'。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=5, unit="tasks")
            queue = TaskQueue(conn)
            conn.commit()

            _, claim = self._claim_one(queue, "hunt:nousage")
            queue.submit(
                claim["attempt_id"],
                _worker_result(claim),
                usage_data=None,
            )

            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertEqual(row["settled"], 1)
            self.assertEqual(row["reserved"], 0)

            stored = conn.execute(
                "SELECT value, availability, reason FROM usage_records WHERE attempt_id = ?",
                (claim["attempt_id"],),
            ).fetchone()
            self.assertIsNotNone(stored)
            self.assertEqual(stored["availability"], "unavailable")
            self.assertIsNone(stored["value"])
            self.assertEqual(stored["reason"], "host did not emit usage telemetry")
        finally:
            conn.close()

    # --------------------------------------------------- 真实超额触发停止
    def test_real_overrun_settles_actual_and_blocks_further_dispatch(self):
        """真实消耗超过预留：settle 按实际消耗量入账（reserved 清零），随后派发被阻断。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=2, unit="tasks")
            queue = TaskQueue(conn)
            conn.commit()

            _, claim = self._claim_one(queue, "hunt:overrun")
            ledger.settle(claim["attempt_id"], actual_amount=5, run_id=self.run_id)
            row = self._budget_row(conn, "bucket_1_hunt")
            self.assertEqual(row["settled"], 5, "actual cost must be booked in full")
            self.assertEqual(row["reserved"], 0)

            # Dispatch is now over budget: next_batch refuses and task stays pending.
            queue.enqueue(self.run_id, "hunt:blocked", "hunt", _hunt_spec("blocked"))
            conn.commit()
            claims = queue.next_batch(self.run_id, limit=1, mode="driver")
            self.assertEqual(claims, [])
            state = conn.execute(
                "SELECT state FROM tasks WHERE task_key = 'hunt:blocked'"
            ).fetchone()["state"]
            self.assertEqual(state, "pending")
        finally:
            conn.close()

    # --------------------------------- 无法约束维度不得称硬上限（降级矩阵）
    def test_enforcement_matrix_tasks_hard_vs_unmeasurable_dimensions_soft(self):
        """可数维度（tasks）enforced 模式硬约束；软/不可用维度降级放行；
        无实测证据时 token 硬上限探测保持 UNKNOWN，绝不宣称可硬控。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "tasks", "enforced", limit_val=1, unit="tasks")
            ledger.set_budget(self.run_id, "tokens", "observed", limit_val=1, unit="tokens")
            conn.commit()

            # Hard dimension: the last unit is protected; the second fails.
            ledger.reserve(self.run_id, "tasks", "att-t1", 1)
            with self.assertRaises(BudgetExhaustedError):
                ledger.reserve(self.run_id, "tasks", "att-t2", 1)

            # Soft dimension (observed): exceeding nominal limit does not block.
            ledger.reserve(self.run_id, "tokens", "att-k1", 5)
            ledger.reserve(self.run_id, "tokens", "att-k2", 5)

            summary = {s["dimension"]: s for s in ledger.get_summary(self.run_id)}
            self.assertEqual(summary["tasks"]["mode"], "enforced")
            self.assertEqual(summary["tokens"]["mode"], "observed")
            tok_reserved = conn.execute(
                "SELECT sum(reserved_val) FROM reservations WHERE run_id = ? AND dimension = 'tokens'",
                (self.run_id,),
            ).fetchone()[0]
            self.assertEqual(tok_reserved, 10)
        finally:
            conn.close()

        budget_feature = probes.probe_single_call_budget(None, probe_level="aggressive")
        self.assertEqual(budget_feature["state"], "unknown")
        self.assertIn("not executed", budget_feature["reason"])

        from auditkit.hosts.doctor import Doctor

        caps = Doctor().probe(probe_cli=False)
        for cap in caps:
            if cap["adapter"] in ("claude_cli", "codex_cli"):
                hard = cap["features"]["hard_token_budget"]
                self.assertEqual(hard["state"], "unknown")
                self.assertNotIn("evidence", hard)
                self.assertIn("method", hard)

        # Mode "unavailable" is the explicit honest-degradation label.
        conn2 = self._connect()
        try:
            ledger2 = BudgetLedger(conn2)
            ledger2.set_budget(self.run_id, "cost", "unavailable", limit_val=0, unit="usd")
            conn2.commit()
            summary = {s["dimension"]: s for s in ledger2.get_summary(self.run_id)}
            self.assertEqual(summary["cost"]["mode"], "unavailable")
            ledger2.reserve(self.run_id, "cost", "att-cost-1", 3, allow_unavailable_passthrough=True)
            summary = {s["dimension"]: s for s in ledger2.get_summary(self.run_id)}
            self.assertEqual(summary["cost"]["mode"], "unavailable")
        finally:
            conn2.close()

    # ------------------------------------------- 三桶物理隔离（hunt 不侵占 verify）
    def test_hunt_claim_cannot_consume_protected_verify_budget(self):
        """V2.1 三桶物理隔离：bucket_1_hunt 耗尽时仅阻塞 hunt，bucket_2_verify 独立可用。"""
        conn = self._connect()
        try:
            ledger = BudgetLedger(conn)
            ledger.set_budget(self.run_id, "bucket_1_hunt", "enforced", limit_val=3, unit="tasks")
            ledger.set_budget(self.run_id, "bucket_2_verify", "enforced", limit_val=1, unit="tasks")
            queue = TaskQueue(conn)
            conn.commit()

            for i in range(4):
                queue.enqueue(self.run_id, f"hunt:p{i}", "hunt", _hunt_spec(f"p{i}"))
            got = queue.next_batch(self.run_id, limit=4, mode="driver")
            self.assertEqual(len(got), 3)

            # bucket_1_hunt is now exhausted: 4th hunt task cannot be claimed.
            self.assertEqual(queue.next_batch(self.run_id, limit=1, mode="driver"), [])

            # Independent bucket_2_verify remains protected and claimable!
            queue.enqueue(self.run_id, "verify:p0", "verify", _verify_spec("p0"))
            got_v = queue.next_batch(self.run_id, limit=1, mode="driver")
            self.assertEqual(len(got_v), 1)
            self.assertEqual(got_v[0]["kind"], "verify")
            self.assertEqual(self._budget_row(conn, "bucket_1_hunt")["reserved"], 3)
            self.assertEqual(self._budget_row(conn, "bucket_2_verify")["reserved"], 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
