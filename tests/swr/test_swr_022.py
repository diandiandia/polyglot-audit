"""SWR-022 acceptance tests: driver and in-session are equally supported work modes.

验收准则原文 (docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2):
| SWR-022 | SR-022 -> SD-01、SD-09 | P2 / SWR-018、SWR-023 | 实现 driver 和 in-session 共用调度、
  领取、提交及暂停切换；同一合成案例状态/报告等价，不支持委派时如实降级。 |

上游系统需求 (SYSTEM_REQUIREMENTS.md §2):
| SR-022 | driver 与 in-session 为同等支持的工作方式，共用审计语义和持久记录，运行前探测宿主能力。
  验收：同一合成案例分别完成相同状态与报告契约；宿主不支持委派或隔离时显式说明降级，
  不能把设想当作已验证。 |

绑定实现: hosts/session_adapter.py:InSessionAdapter (DSR-030/075),
app/service.py:run_dispatch_loop (driver 路径, DSR-064), hosts/doctor.py (能力披露)。
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import StateError  # noqa: E402
from auditkit.hosts.concurrency import ConcurrencyController  # noqa: E402
from auditkit.hosts.doctor import Doctor  # noqa: E402
from auditkit.hosts.session_adapter import InSessionAdapter  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.event_store import EventStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"

DANGER_SOURCE = "import os\n\n\ndef handler(user_input):\n    os.system(user_input)\n"


def _attempt_usage(claim, value=20):
    """Per-attempt usage dict, as the worker execution envelope returns it."""
    return {
        "schema_version": "2.1",
        "attempt_id": claim["attempt_id"],
        "dimension": "tokens",
        "availability": "exact",
        "value": value,
        "unit": "tokens",
        "source": "host_cli_report",
    }


class _FakeAdapter:
    """Minimal host driver adapter stand-in (dispatch attributes only).

    Carries no usage state: under the per-task usage envelope the usage
    travels with each execution's return value, never on the adapter.
    """

    def __init__(self):
        self.max_retries = 2
        self.backoff_base = 0.01
        self.backoff_max = 0.05


class TestSWR022(unittest.TestCase):
    """同一合成案例 driver 与 in-session 终态/记录等价；缺委派如实降级；
    暂停后切换引擎状态保持。"""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="swr-022-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------ helpers
    def _make_config(self, target, run_dir):
        return {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": 12,
                "bucket_2_verify": 12,
                "bucket_3_escalate": 5,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def _prepare(self, name):
        """Same synthetic case: two files, each a T1 hunt unit, plus recon."""
        target = self.temp_dir / f"target-{name}"
        (target / "src").mkdir(parents=True)
        (target / "src" / "mod_a.py").write_text(DANGER_SOURCE, encoding="utf-8")
        (target / "src" / "mod_b.py").write_text(DANGER_SOURCE, encoding="utf-8")
        run_dir = self.temp_dir / f"run-{name}"
        config = self._make_config(target, run_dir)
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, run_dir, config)
        self.app.activate(prep["run_id"], run_dir)
        return prep["run_id"], run_dir

    @staticmethod
    def _worker_result(claim):
        """Deterministic synthetic worker output, shared by BOTH engines."""
        kind = claim["kind"]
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

    def _db_counts(self, run_dir):
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            tasks = {
                r["state"]: r["c"]
                for r in conn.execute(
                    "SELECT state, count(*) c FROM tasks GROUP BY state"
                ).fetchall()
            }
            attempts = conn.execute("SELECT count(*) c FROM attempts").fetchone()["c"]
            receipts = conn.execute(
                "SELECT count(*) c FROM attempts WHERE result_digest IS NOT NULL"
            ).fetchone()["c"]
            usage = conn.execute(
                "SELECT dimension, availability, value, count(*) c FROM usage_records "
                "GROUP BY dimension, availability, value"
            ).fetchall()
            return {
                "tasks": tasks,
                "attempts": attempts,
                "results": receipts,
                "usage": [dict(r) for r in usage],
            }
        finally:
            conn.close()

    def _projection(self, run_dir):
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            run_id = conn.execute("SELECT run_id FROM runs LIMIT 1").fetchone()["run_id"]
            return EventStore(conn).replay_events(run_id)
        finally:
            conn.close()

    def _budget_summary(self, run_dir, run_id):
        conn = get_db_connection(Path(run_dir) / "events.db")
        try:
            from auditkit.ledger.budget import BudgetLedger

            return {
                s["dimension"]: {
                    k: s[k] for k in ("mode", "limit", "settled", "reserved", "remaining")
                }
                for s in BudgetLedger(conn).get_summary(run_id)
            }
        finally:
            conn.close()

    # --------------------------------- 同一合成案例两路径等价
    def test_same_synthetic_case_driver_and_in_session_equivalent(self):
        """同一合成案例分别经 driver 与 in-session 完成：终态、任务分布、预算汇总与用量等价。"""
        facts = {}
        for mode in ("driver", "in_session"):
            run_id, run_dir = self._prepare(mode)
            adapter = _FakeAdapter()

            if mode == "driver":
                def execute_fn(claim):
                    return self._worker_result(claim), _attempt_usage(claim)

                summary = self.app.run_dispatch_loop(
                    run_id, run_dir,
                    execute_fn,
                    adapter=adapter,
                    controller=ConcurrencyController(initial=2, maximum=2),
                )
                self.assertEqual(summary["stop_reason"], "queue_drained")
                self.assertEqual(summary["failed"], 0)
            else:
                session = InSessionAdapter(self.app, run_dir)
                while True:
                    claims = session.next_task(run_id, batch_size=10)
                    if not claims:
                        break
                    for claim in claims:
                        result = self._worker_result(claim)
                        usage = self.app.build_usage(
                            _attempt_usage(claim), claim["attempt_id"]
                        )
                        session.submit_task(run_id, claim["attempt_id"], result, usage=usage)

            fin = self.app.finalize(run_id, run_dir, findings=[])
            facts[mode] = {
                "final_state": fin["final_state"],
                "gates": fin["gates"],
                "incomplete_reasons": fin["incomplete_reasons"],
                "status": self.app.status(run_id, run_dir),
                "counts": self._db_counts(run_dir),
                "projection": self._projection(run_dir),
                "budgets": self._budget_summary(run_dir, run_id),
            }

        driver, in_session = facts["driver"], facts["in_session"]

        self.assertEqual(driver["final_state"], "complete")
        self.assertEqual(in_session["final_state"], driver["final_state"])
        self.assertEqual(driver["status"]["state"], "complete")
        self.assertEqual(in_session["status"]["state"], driver["status"]["state"])
        self.assertEqual(driver["gates"], in_session["gates"])
        self.assertEqual(driver["incomplete_reasons"], in_session["incomplete_reasons"])

        self.assertEqual(driver["counts"]["tasks"], in_session["counts"]["tasks"])
        self.assertEqual(driver["counts"]["tasks"].get("done"), 3)
        self.assertEqual(driver["counts"]["results"], 3)
        self.assertEqual(in_session["counts"]["results"], driver["counts"]["results"])

        self.assertEqual(driver["projection"]["state"], in_session["projection"]["state"])
        self.assertEqual(len(driver["projection"]["tasks"]), 3)
        def _norm_tasks(tasks_map):
            normalized = []
            for v in tasks_map.values():
                item = {
                    k: (val.split(":", 1)[0] if k == "task_key" else val)
                    for k, val in v.items()
                    if k != "task_id"
                }
                normalized.append(item)
            return sorted(normalized, key=lambda x: (x.get("task_key", ""), x.get("bucket_id", ""), x.get("state", "")))

        self.assertEqual(
            _norm_tasks(driver["projection"]["tasks"]),
            _norm_tasks(in_session["projection"]["tasks"]),
        )

        self.assertEqual(driver["budgets"], in_session["budgets"])
        self.assertEqual(driver["counts"]["usage"], in_session["counts"]["usage"])
        self.assertEqual(driver["budgets"]["bucket_1_hunt"]["settled"], 3)
        self.assertEqual(driver["counts"]["usage"][0]["value"], 20)
        self.assertEqual(driver["counts"]["usage"][0]["c"], 3)

    # ------------------------------- 缺委派如实标 sequential_fallback
    def test_missing_delegation_honestly_labeled_sequential_fallback(self):
        """未测/无委派：adapter 模式如实为 sequential_fallback，doctor 能力矩阵
        按真实模式披露；未执行委派试探时保持 UNKNOWN，绝不静默升级为 enforced。"""
        run_id, run_dir = self._prepare("fallback")
        adapter = InSessionAdapter(self.app, run_dir)  # delegation unmeasured
        self.assertEqual(adapter.mode, "sequential_fallback")
        self.assertIsNone(adapter.supports_subagents)

        # A failed delegation trial keeps the honest fallback label.
        def reject(_prompt):
            raise RuntimeError("host cannot spawn sub-agents")

        feature = adapter.probe_delegation(reject, probe_level="aggressive")
        self.assertEqual(feature["state"], "unknown")
        self.assertEqual(adapter.mode, "sequential_fallback")
        self.assertFalse(adapter.supports_subagents)

        # The doctor reports the REAL session shape with per-feature evidence.
        caps = Doctor().probe(probe_cli=False, session_mode=adapter.mode)
        session_cap = next(c for c in caps if c["adapter"] == "in_session")
        fallback = session_cap["features"]["sequential_session_fallback"]
        self.assertEqual(fallback["state"], "enforced")
        self.assertEqual(fallback["method"], "InSessionAdapter mode introspection")
        self.assertIn("sequential", fallback["evidence"])

        delegation = session_cap["features"]["subagent_delegation"]
        self.assertEqual(delegation["state"], "unknown")
        self.assertIn("method", delegation)
        self.assertNotIn("evidence", delegation)

        # Unmeasured session mode stays UNKNOWN, never promoted.
        caps = Doctor().probe(probe_cli=False, session_mode=None)
        session_cap = next(c for c in caps if c["adapter"] == "in_session")
        self.assertEqual(
            session_cap["features"]["sequential_session_fallback"]["state"], "unknown"
        )

        # The measured subagent mode is also disclosed as such.
        caps = Doctor().probe(probe_cli=False, session_mode="subagent")
        session_cap = next(c for c in caps if c["adapter"] == "in_session")
        self.assertEqual(
            session_cap["features"]["sequential_session_fallback"]["state"], "enforced"
        )
        self.assertIn("sub-agent", session_cap["features"]["sequential_session_fallback"]["evidence"])

    # ----------------------------- 暂停后切换引擎状态保持
    def test_pause_then_engine_switch_preserves_state_and_record(self):
        """driver 派发 1 个任务后暂停：两条路径都如实拒绝新派发（stop sequence），
        resume+activate 后 in-session 接续完成，终态 complete，账本无重复结果。"""
        run_id, run_dir = self._prepare("switch")
        adapter = _FakeAdapter()

        # Driver path: dispatch exactly one task, then stop on the caller cap.
        summary = self.app.run_dispatch_loop(
            run_id, run_dir,
            lambda claim: self._worker_result(claim),
            adapter=adapter,
            controller=ConcurrencyController(initial=1, maximum=1),
            max_batches=1,
        )
        self.assertEqual(summary["batches"], 1)
        self.assertEqual(summary["submitted"], 1)
        self.assertIsNone(summary["stop_reason"], "caller-cap stop, not a queue/state stop")

        conn = get_db_connection(run_dir / "events.db")
        try:
            receipt_before = conn.execute(
                "SELECT attempt_id, receipt_json FROM attempts WHERE result_digest IS NOT NULL"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(receipt_before), 1)

        # Pause: dispatch stops for BOTH engines; in-flight leases are reported.
        paused = self.app.pause(run_id, run_dir, reason="engine switch under test")
        self.assertEqual(paused["state"], "paused")
        self.assertEqual(paused["in_flight_tasks"], 0)

        # Driver path refuses new dispatch with the honest stop reason.
        summary = self.app.run_dispatch_loop(
            run_id, run_dir, lambda claim: self._worker_result(claim), adapter=adapter
        )
        self.assertEqual(summary["batches"], 0)
        self.assertEqual(summary["stop_reason"], "paused_or_blocked")

        # In-session path is refused through the same stop sequence.
        session = InSessionAdapter(self.app, run_dir)
        with self.assertRaises(StateError):
            session.next_task(run_id)

        # Resume verifies integrity and returns run to 'active'; in-session continues.
        resumed = self.app.resume(run_id, run_dir)
        self.assertTrue(resumed["verified"])
        self.assertEqual(resumed["state"], "active")

        dispatched = 0
        while True:
            claims = session.next_task(run_id, batch_size=10)
            if not claims:
                break
            for claim in claims:
                result = self._worker_result(claim)
                usage = self.app.build_usage(_attempt_usage(claim), claim["attempt_id"])
                session.submit_task(run_id, claim["attempt_id"], result, usage=usage)
                dispatched += 1
        self.assertEqual(dispatched, 2, "the remaining two tasks are done in-session")

        fin = self.app.finalize(run_id, run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")

        conn = get_db_connection(run_dir / "events.db")
        try:
            receipts = conn.execute(
                "SELECT attempt_id, receipt_json, task_id FROM attempts "
                "WHERE result_digest IS NOT NULL ORDER BY attempt_id"
            ).fetchall()
            tasks_by_state = {
                r["state"]: r["c"]
                for r in conn.execute("SELECT state, count(*) c FROM tasks GROUP BY state").fetchall()
            }
            task_ids_with_results = [r["task_id"] for r in receipts]
        finally:
            conn.close()
        # State survived the engine switch: 3 tasks, 3 results, no duplicates.
        self.assertEqual(tasks_by_state.get("done"), 3)
        self.assertEqual(len(receipts), 3)
        self.assertEqual(len(set(task_ids_with_results)), 3)
        self.assertEqual(
            {r["attempt_id"]: r["receipt_json"] for r in receipts}[receipt_before[0]["attempt_id"]],
            receipt_before[0]["receipt_json"],
            "the driver-phase receipt must survive the engine switch untouched",
        )
        # The run state projection reconciles across the switch.
        projection = self._projection(run_dir)
        self.assertEqual(projection["state"], "complete")


if __name__ == "__main__":
    unittest.main()
