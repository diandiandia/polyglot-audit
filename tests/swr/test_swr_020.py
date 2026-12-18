"""SWR-020 acceptance tests: host-sourced usage telemetry with recomputable accounting.

验收准则原文 (docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2):
| SWR-020 | SR-020 -> SD-07 | P2 / SWR-019 | 实现宿主来源的用量和重试指标、完整率及不可得标识；
  构造缺失/混合来源数据，分子分母和估计均可复算。 |

上游系统需求 (SYSTEM_REQUIREMENTS.md §2):
| SR-020 | 低自耗：……并记录可得的输入、输出、缓存、重试和费用。验收：指标注明分子、分母、
  数据来源和缺失率；未知值不写成零，目标是否达成由独立评测判断。 |

绑定实现: ledger/usage.py (DSR-033), ledger/task_queue.py:submit 的 usage_settled 事件
(IFC-05 / DSR-033), app/service.py:build_usage + _apply_usage_records (DSR-067),
reporting/generator.py:_render_cost_report (COST.md)。
"""

import re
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
from auditkit.contracts.errors import InvalidInputError  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402
from auditkit.ledger.usage import parse_usage  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"
FIXTURES_APP = REPO_ROOT / "tests" / "fixtures" / "pyapp" / "app"

DANGER_SOURCE = "import os\n\n\ndef handler(user_input):\n    os.system(user_input)\n"


class TestSWR020(unittest.TestCase):
    """三态用量（exact/estimated/unavailable）可复算、缺失率如实、事件带来源、
    COST.md 汇总与 usage_records 一致。"""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="swr-020-"))
        self.app = AuditAppService(SKILL_DIR)
        self.run_dir = self.temp_dir / "run"
        self._run_id = None

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------ helpers
    @property
    def run_id(self):
        if self._run_id is None:
            conn = get_db_connection(self.run_dir / "events.db")
            try:
                self._run_id = conn.execute("SELECT run_id FROM runs LIMIT 1").fetchone()["run_id"]
            finally:
                conn.close()
        return self._run_id

    def _usage(self, attempt_id, availability, value=None, dimension="tokens",
               source="host_cli_report", reason=None):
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
        if reason is not None:
            data["reason"] = reason
        if availability == "unavailable":
            data["reason"] = reason or "host CLI did not report a usage block"
        return data

    def _prepare(self, with_tokens_budget=True):
        """Prepare + activate a two-hunt-unit run so three attempts exist."""
        target = self.temp_dir / "target"
        (target / "a").mkdir(parents=True)
        (target / "b").mkdir(parents=True)
        (target / "a" / "danger.py").write_text(DANGER_SOURCE, encoding="utf-8")
        (target / "b" / "danger.py").write_text(DANGER_SOURCE, encoding="utf-8")
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": 10,
                "bucket_2_verify": 5,
                "bucket_3_escalate": 2,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, self.run_dir, config)
        self.app.activate(prep["run_id"], self.run_dir)
        return prep

    def _worker_result(self, claim):
        kind = claim["kind"]
        return {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": kind,
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }

    def _submit(self, claim, usage):
        result = self._worker_result(claim)
        self.app.submit(
            self.run_id, claim["attempt_id"], result, run_dir=self.run_dir, usage=usage
        )

    def _drain_with_mixed_usage(self):
        """Recon keeps NO usage (missing), hunt A exact 100, hunt B unavailable."""
        self._prepare()
        claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
        self.assertEqual(len(claims), 3, "recon + 2 hunt tasks expected")
        recon = [c for c in claims if c["kind"] == "recon"]
        hunts = [c for c in claims if c["kind"] != "recon"]
        self.assertEqual(len(recon), 1)
        self.assertEqual(len(hunts), 2)
        self._submit(recon[0], usage=None)
        self._submit(hunts[0], usage=self._usage(hunts[0]["attempt_id"], "exact", 100))
        self._submit(hunts[1], usage=self._usage(hunts[1]["attempt_id"], "unavailable"))
        return claims

    def _usage_rows(self):
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            return conn.execute(
                "SELECT attempt_id, dimension, availability, value, unit, source, reason "
                "FROM usage_records WHERE run_id = ?",
                (self.run_id,),
            ).fetchall()
        finally:
            conn.close()

    # --------------------------------------------- 三态结算可复算（分子分母）
    def test_three_state_usage_settlement_is_recomputable(self):
        """exact/estimated/unavailable 三态结算可从 usage_records 独立复算."""
        self._drain_with_mixed_usage()

        rows = self._usage_rows()
        self.assertEqual(len(rows), 3, "missing usage records explicit unavailable row with null value")

        numerator = sum(
            r["value"] for r in rows
            if r["dimension"] == "tokens" and r["availability"] in ("exact", "estimated")
        )
        self.assertEqual(numerator, 100)

        # Independent recomputation of settled tasks and attempt count from ledger.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            settled_tasks = conn.execute(
                "SELECT settled FROM budget_dimensions WHERE run_id = ? AND dimension = 'bucket_1_hunt'",
                (self.run_id,),
            ).fetchone()["settled"]
            attempts = conn.execute(
                "SELECT count(*) c FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
                "WHERE t.run_id = ?",
                (self.run_id,),
            ).fetchone()["c"]
        finally:
            conn.close()
        self.assertEqual(settled_tasks, 3)
        self.assertEqual(attempts, 3)

        unavail = [r for r in rows if r["availability"] == "unavailable"]
        self.assertEqual(len(unavail), 2)
        for u in unavail:
            self.assertIsNone(u["value"])
            self.assertTrue(u["reason"])

        parse_usage(self._usage("att-x", "estimated", 42))
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            from auditkit.ledger.usage import store_usage
            from auditkit.ledger.event_store import utc_now_iso

            store_usage(conn, self.run_id, parse_usage(self._usage("att-x", "estimated", 42)),
                        utc_now_iso())
            conn.commit()
        finally:
            conn.close()

    def test_estimated_and_unavailable_dimensions_reported_honestly(self):
        """维度汇总可得性与 COST.md 如实披露 exact/estimated/unavailable."""
        self._drain_with_mixed_usage()
        from auditkit.ledger.event_store import utc_now_iso
        from auditkit.ledger.usage import parse_usage, store_usage

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            store_usage(conn, self.run_id,
                        parse_usage(self._usage("att-est-cost", "estimated", value=7,
                                                dimension="cost", source="host_adapter")),
                        utc_now_iso())
            store_usage(conn, self.run_id,
                        parse_usage(self._usage("att-u2", "unavailable", dimension="retries_dim",
                                                source="host_adapter", reason="no cost block")),
                        utc_now_iso())
            conn.commit()
            rows = self._usage_rows()
        finally:
            conn.close()

        cost_rows = [r for r in rows if r["dimension"] == "cost"]
        self.assertEqual(cost_rows[0]["availability"], "estimated")
        self.assertEqual(cost_rows[0]["value"], 7)
        retries_rows = [r for r in rows if r["dimension"] == "retries_dim"]
        self.assertEqual(retries_rows[0]["availability"], "unavailable")
        self.assertIsNone(retries_rows[0]["value"])

        self.app.finalize(self.run_id, self.run_dir, findings=[])
        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")
        # 2026-12-12 review: this fixture records usage for 2 of its attempts
        # (one estimated) — the sum is a known SUBTOTAL over measured
        # attempts, never an exact total.
        self.assertIn("**Token Metering Status**: subtotal", cost_md)
        self.assertIn("attempts with usage telemetry", cost_md)

    # --------------------------------------------------------- 缺失率如实
    def test_missing_usage_rate_is_recomputable_and_not_zero_filled(self):
        """缺失率 =（不可用+未上报尝试数）/ 总尝试数，可从 usage_records 独立复算；
        缺失的尝试不得写零值记录。"""
        claims = self._drain_with_mixed_usage()

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            total_attempts = conn.execute(
                "SELECT count(*) c FROM attempts a JOIN tasks t ON a.task_id = t.task_id "
                "WHERE t.run_id = ?",
                (self.run_id,),
            ).fetchone()["c"]
            missing_rows = conn.execute(
                """
                SELECT count(*) AS cnt
                FROM attempts a
                JOIN tasks t ON a.task_id = t.task_id
                LEFT JOIN usage_records u ON u.attempt_id = a.attempt_id
                WHERE t.run_id = ? AND (u.attempt_id IS NULL OR u.availability = 'unavailable')
                """,
                (self.run_id,),
            ).fetchone()["cnt"]
        finally:
            conn.close()

        expected_missing = 2  # recon submitted without usage + unavailable hunt
        self.assertEqual(total_attempts, 3)
        self.assertEqual(missing_rows, expected_missing)
        self.assertAlmostEqual(expected_missing / total_attempts, 2 / 3)

        rows = self._usage_rows()
        self.assertTrue(all(r["value"] is not None or r["availability"] == "unavailable"
                            for r in rows))
        self.assertTrue(all(not (r["availability"] == "unavailable" and r["value"] == 0)
                            for r in rows))
        recon_attempt = [c for c in claims if c["kind"] == "recon"][0]["attempt_id"]
        recon_row = next(r for r in rows if r["attempt_id"] == recon_attempt)
        self.assertEqual(recon_row["availability"], "unavailable")
        self.assertIsNone(recon_row["value"])

    # ------------------------------------------------------ 事件与记录携带来源
    def test_usage_settled_event_carries_source_availability_and_reason(self):
        """每次提交均有 attempt_submitted 事件和显式 usage_records（exact/unavailable 均不假造零）."""
        self._drain_with_mixed_usage()

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            sub_events = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'attempt_submitted' "
                "AND run_id = ? ORDER BY revision",
                (self.run_id,),
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(sub_events), 3, "one attempt_submitted event per submitted attempt")

        rows = self._usage_rows()
        self.assertEqual(len(rows), 3)
        for r in rows:
            self.assertIn(r["availability"], ("exact", "estimated", "unavailable"))
            self.assertTrue(r["source"])
            self.assertTrue(r["attempt_id"])
            self.assertTrue(r["dimension"])

        exact = [r for r in rows if r["availability"] == "exact"][0]
        self.assertEqual(exact["value"], 100)
        self.assertEqual(exact["source"], "host_cli_report")
        self.assertIsNone(exact["reason"])

        unavailable = [
            r for r in rows
            if r["availability"] == "unavailable"
            and r["reason"] == "host CLI did not report a usage block"
        ]
        self.assertEqual(len(unavailable), 1)
        self.assertIsNone(unavailable[0]["value"])
        self.assertEqual(unavailable[0]["source"], "host_cli_report")

        missing = [
            r for r in rows
            if r["reason"] == "host did not emit usage telemetry"
        ]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["availability"], "unavailable")
        self.assertIsNone(missing[0]["value"])

    # ------------------------------------------- build_usage 用量信封三态
    def test_build_usage_maps_worker_usage_envelope_to_exact_estimated_unavailable(self):
        self._prepare(with_tokens_budget=False)

        def envelope(availability="estimated", value=15, attempt_id="att-a", **extra):
            payload = {
                "schema_version": "2.1",
                "dimension": "tokens",
                "availability": availability,
                "unit": "tokens",
                "source": "ClaudeDriverAdapter",
            }
            if value is not None:
                payload["value"] = value
            if attempt_id:
                payload["attempt_id"] = attempt_id
            payload.update(extra)
            return payload

        declared = self.app.build_usage(envelope(availability="exact"), "att-a")
        self.assertEqual(declared["availability"], "exact")
        self.assertEqual(declared["value"], 15)
        self.assertEqual(declared["dimension"], "tokens")
        self.assertEqual(declared["source"], "ClaudeDriverAdapter")

        undeclared = self.app.build_usage({"input_tokens": 10, "output_tokens": 5}, "att-b")
        self.assertEqual(undeclared["availability"], "estimated")
        self.assertEqual(undeclared["value"], 15)
        self.assertEqual(undeclared["unit"], "tokens")

        foreign = self.app.build_usage(envelope(attempt_id="att-foreign"), "att-c")
        self.assertEqual(foreign["attempt_id"], "att-c")

        empty = self.app.build_usage({}, "att-d")
        self.assertEqual(empty["availability"], "unavailable")
        self.assertIsNone(empty["value"])
        self.assertTrue(empty["reason"])

        nothing = self.app.build_usage(None, "att-e")
        self.assertEqual(nothing["availability"], "unavailable")
        self.assertIsNone(nothing["value"])

        class _Adapter:
            def __init__(self, last_usage):
                self.last_usage = last_usage

        legacy = self.app.build_usage(
            _Adapter({"input_tokens": 10, "output_tokens": 5, "availability": "exact"}),
            "att-f",
        )
        self.assertEqual(legacy["availability"], "unavailable")
        self.assertIsNone(legacy["value"])

        with self.assertRaises(InvalidInputError):
            parse_usage(self._usage("att-g", "unavailable", value=0))

    # --------------------------------------------- COST.md 与 usage 一致
    def test_cost_md_summary_matches_usage_records_and_ledger(self):
        self._prepare(with_tokens_budget=False)
        claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
        recon = [c for c in claims if c["kind"] == "recon"][0]
        hunts = [c for c in claims if c["kind"] != "recon"]
        self.assertEqual(len(hunts), 2)

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            TaskQueue(conn).fail_attempt(
                hunts[0]["attempt_id"], "HOST_FAILURE", "transient", retryable=True
            )
        finally:
            conn.close()

        retry_claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
        self.assertEqual(len(retry_claims), 1)
        retried = retry_claims[0]
        self.assertEqual(retried["task_id"], hunts[0]["task_id"])

        self._submit(recon, usage=self._usage(recon["attempt_id"], "estimated", 50))
        self._submit(retried, usage=self._usage(retried["attempt_id"], "exact", 120))
        self._submit(hunts[1], usage=self._usage(hunts[1]["attempt_id"], "unavailable"))

        rows = self._usage_rows()
        recomputed_tokens = sum(
            r["value"] for r in rows
            if r["dimension"] == "tokens" and r["availability"] in ("exact", "estimated")
        )
        recomputed_status = (
            "exact" if all(r["availability"] == "exact" for r in rows
                           if r["availability"] in ("exact", "estimated"))
            else "estimated"
        )

        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")

        self.assertRegex(cost_md, r"\*\*Token Metering Status\*\*: exact|estimated")
        self.assertNotIn("no usage records were persisted", cost_md)
        self.assertIn(f"**Token Metering Status**: {recomputed_status}", cost_md)
        self.assertIn("**Retries**: 1", cost_md)

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            by_kind = {
                r["kind"]: r["c"]
                for r in conn.execute(
                    "SELECT kind, count(*) c FROM tasks WHERE run_id = ? GROUP BY kind",
                    (self.run_id,),
                ).fetchall()
            }
            tasks_total = conn.execute(
                "SELECT count(*) c FROM tasks WHERE run_id = ?", (self.run_id,)
            ).fetchone()["c"]
        finally:
            conn.close()
        stage_rows = dict(re.findall(r"\| `(\w+)` \| (\d+) \|", cost_md))
        stage_counts = {k: int(v) for k, v in stage_rows.items()}
        self.assertEqual(stage_counts.get("recon"), by_kind.get("recon", 0))
        self.assertEqual(stage_counts.get("hunt"), by_kind.get("hunt", 0))
        self.assertEqual(stage_counts.get("verify"), by_kind.get("verify", 0))
        self.assertEqual(stage_counts.get("report"), 1)
        reported_total = int(re.search(r"\*\*Total Executed Tasks\*\*: (\d+)", cost_md).group(1))
        self.assertEqual(reported_total, sum(stage_counts.values()))
        self.assertEqual(reported_total, tasks_total + 1)

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            retry_rows = conn.execute(
                """
                SELECT count(*) - 1 AS extra_attempts
                FROM attempts a JOIN tasks t ON a.task_id = t.task_id
                WHERE t.run_id = ?
                GROUP BY a.task_id HAVING count(*) > 1
                """,
                (self.run_id,),
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(sum(r["extra_attempts"] for r in retry_rows), 1)

        self.assertEqual(recomputed_tokens, 170)
        self.assertEqual(recomputed_status, "estimated")

    def test_cost_md_states_unavailable_reason_when_no_usage_persisted(self):
        self._prepare(with_tokens_budget=False)
        claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
        for c in claims:
            self._submit(c, usage=None)
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")
        self.assertIn("**Token Metering Status**: unavailable", cost_md)
        self.assertIn("none carried a token-dimension value", cost_md)
        self.assertNotIn("**Token Metering Status**: exact", cost_md)
        self.assertNotIn("**Token Metering Status**: estimated", cost_md)
        self.assertIn("unavailable (Host CLI does not report cache hit counts)", cost_md)


    # --------------------------------------------- O-03 分母口径（入队 vs 执行）
    def test_cost_md_enqueued_and_executed_reconcile_with_ledger(self):
        """COST.md 必须把入队总数与实际执行数分列为两行（O-03 运行教训：
        曾把 4464 个入队任务全部标成"总执行任务数"）。执行数可从账本独立
        复算 = done+quarantined+failed 任务数 + 1 个 finalize 报告阶段任务；
        归一化比率（Tasks/kLOC）的分母必须用执行口径并在原因串注明。"""
        self._prepare(with_tokens_budget=False)
        # Claim only TWO of the three plan tasks and process exactly those:
        # the unclaimed hunt stays queued (and lease-free), so the run
        # finalizes with dispatched-work < plan scope on purpose.
        claims = self.app.next(self.run_id, self.run_dir, batch_size=2)
        self.assertEqual(len(claims), 2)
        self._submit(claims[0], usage=self._usage(claims[0]["attempt_id"], "exact", 100))
        self._submit(claims[1], usage=None)

        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")

        # Ledger recomputation: enqueued = all task rows + the report stage;
        # executed = processed terminal states + the report stage.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            enqueued_tasks = conn.execute(
                "SELECT count(*) c FROM tasks WHERE run_id = ?", (self.run_id,)
            ).fetchone()["c"]
            executed_tasks = conn.execute(
                "SELECT count(*) c FROM tasks WHERE run_id = ? "
                "AND state IN ('done', 'failed', 'quarantined')",
                (self.run_id,),
            ).fetchone()["c"]
        finally:
            conn.close()
        total_enqueued = enqueued_tasks + 1   # + the synthesized report stage
        total_executed = executed_tasks + 1
        self.assertNotEqual(total_enqueued, total_executed)

        self.assertIn(f"**Total Enqueued Tasks**: {total_enqueued}", cost_md)
        self.assertIn(f"**Total Executed Tasks**: {total_executed}", cost_md)
        # The old mislabel must not come back: the executed line carries the
        # executed count only.
        self.assertNotIn(f"**Total Executed Tasks**: {total_enqueued}", cost_md)
        # The rate denominator is stated in the report itself.
        self.assertIn("denominator: executed tasks", cost_md)


if __name__ == "__main__":
    unittest.main()
