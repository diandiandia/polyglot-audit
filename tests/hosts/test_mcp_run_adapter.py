"""Tests for run-bound MCP adapter (v2.1): run binding, cross-run rejection,
5MB payload cap, and strict artifact_id lookup blocking path-based reads."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.app.service import AuditService
from auditkit.contracts.errors import LimitExceededError, PathEscapeError
from auditkit.hosts.errors import RunMismatchError
from auditkit.hosts.mcp_adapter import MCPServer, McpRunAdapter
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import BudgetLedger
from auditkit.ledger.db import get_db_connection, init_database
from auditkit.ledger.task_queue import TaskQueue

SKILL_DIR = Path("/root/polyglot-audit/skill")

_RESULT_TEMPLATE = {
    "schema_version": "2.1",
    "kind": "hunt",
    "cards_cited": ["other:unit-test"],
    "records": [],
    "overflow": [],
    "coverage": [],
}


class TestMcpRunAdapter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="mcp-run-test-")
        self.db_path = Path(self.temp_dir) / "events.db"
        init_database(self.db_path)
        self.conn = get_db_connection(self.db_path)
        for run_id in ("run-a", "run-b"):
            self.conn.execute(
                """
                INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at)
                VALUES (?, 'snp-01', 'active', '2.1', '2.1.0', '2.1.0', 'cfg', 0, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
                """,
                (run_id,),
            )
            BudgetLedger(self.conn).init_three_buckets(
                run_id, bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=2
            )
        self.queue = TaskQueue(self.conn)
        self.app = AuditService(SKILL_DIR)
        self.adapter = McpRunAdapter(self.temp_dir, self.app, "run-a")

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.temp_dir)

    def _enqueue_one(self):
        self.queue.enqueue(
            "run-a",
            "hunt:u1",
            "hunt",
            {"schema_version": "2.1", "task_kind": "hunt", "snapshot_id": "snp-01", "unit": {"unit_id": "u1", "ranges": []}},
        )
        return self.adapter.next("run-a")["claims"][0]

    def test_full_cycle_within_bound_run(self):
        claim = self._enqueue_one()
        self.assertNotIn("claim_token", claim)
        result = dict(_RESULT_TEMPLATE, task_id=claim["task_id"], attempt_id=claim["attempt_id"])
        receipt = self.adapter.submit("run-a", claim["attempt_id"], result)
        self.assertTrue(receipt["ok"])
        status = self.adapter.status("run-a")
        self.assertEqual(status["state"], "active")

    def test_cross_run_next_rejected(self):
        self.queue.enqueue(
            "run-b",
            "hunt:u2",
            "hunt",
            {"schema_version": "2.1", "task_kind": "hunt", "snapshot_id": "snp-01", "unit": {"unit_id": "u2", "ranges": []}},
        )
        with self.assertRaises(RunMismatchError):
            self.adapter.next("run-b")

    def test_cross_run_status_rejected(self):
        with self.assertRaises(RunMismatchError):
            self.adapter.status("run-b")

    def test_cross_run_submit_rejected(self):
        claim = self._enqueue_one()
        result = dict(_RESULT_TEMPLATE, task_id=claim["task_id"], attempt_id=claim["attempt_id"])
        with self.assertRaises(RunMismatchError):
            self.adapter.submit("run-b", claim["attempt_id"], result)

    def test_cross_run_read_artifact_rejected(self):
        with self.assertRaises(RunMismatchError):
            self.adapter.read_artifact("run-b", "art-123")

    def test_oversized_submit_rejected(self):
        claim = self._enqueue_one()
        big = {"records": [{"data": "x" * (5 * 1024 * 1024 + 100)}]}
        result = dict(_RESULT_TEMPLATE, task_id=claim["task_id"], attempt_id=claim["attempt_id"], records=big["records"])
        with self.assertRaises(LimitExceededError):
            self.adapter.submit("run-a", claim["attempt_id"], result)

    def test_read_artifact_strict_id_and_blocks_paths(self):
        claim = self._enqueue_one()
        result = dict(_RESULT_TEMPLATE, task_id=claim["task_id"], attempt_id=claim["attempt_id"])
        self.adapter.submit("run-a", claim["attempt_id"], result)

        art_meta = ArtifactManager(self.temp_dir, self.conn).publish_artifact(
            "run-a", "report", "report/summary.txt", b"Audit summary"
        )
        self.assertEqual(self.adapter.read_artifact("run-a", art_meta["artifact_id"])["content"], "Audit summary")

        # Unknown / path-like / sensitive file reads rejected cleanly
        for bad_id in ("art-nonexistent", "events.db", "tasks/t1/claim.json", "../outside.txt", "/etc/passwd"):
            with self.assertRaises(PathEscapeError):
                self.adapter.read_artifact("run-a", bad_id)

        # Unregistered `relative_path` rejected by MCPServer directly
        server = MCPServer(self.temp_dir, self.app)
        with self.assertRaises(PathEscapeError):
            server.handle_call("read_artifact", {"run_id": "run-a", "relative_path": "report/summary.txt"})

    def test_mcp_hunt_submission_enqueues_verify_task_via_service(self):
        run_dir = Path(self.temp_dir) / "mcp-flow"
        run_dir.mkdir()
        init_database(run_dir / "events.db")
        conn = get_db_connection(run_dir / "events.db")
        conn.execute(
            """
            INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at)
            VALUES ('run-mcp', 'snp-mcp', 'active', '2.1', '2.1.0', '2.1.0', 'cfg', 0, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
            """
        )
        BudgetLedger(conn).init_three_buckets(
            "run-mcp", bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=2
        )
        (run_dir / "snapshot").mkdir()
        (run_dir / "snapshot" / "app.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")
        TaskQueue(conn).enqueue(
            "run-mcp",
            "hunt:u-mcp",
            "hunt",
            {
                "schema_version": "2.1",
                "task_kind": "hunt",
                "snapshot_id": "snp-mcp",
                "unit": {"unit_id": "u-mcp", "language": "python", "ranges": [{"path": "app.py", "line_start": 1, "line_end": 2}]},
            },
        )

        app = AuditService(SKILL_DIR)
        adapter = McpRunAdapter(run_dir, app, "run-mcp")
        claim = adapter.next("run-mcp")["claims"][0]
        self.assertEqual(claim["packet_ref"], f"tasks/{claim['task_id']}/packet.json")
        pkt_row = conn.execute(
            "SELECT artifact_id FROM artifacts WHERE run_id = 'run-mcp' AND relative_path = ?",
            (claim["packet_ref"],),
        ).fetchone()
        self.assertIsNotNone(pkt_row)
        via_tool = adapter.read_artifact("run-mcp", pkt_row["artifact_id"])
        packet = json.loads(via_tool["content"])
        self.assertEqual(packet["task_kind"], "hunt")
        self.assertIn("os.system", packet["prompt_text"])

        candidate = {
            "schema_version": "2.1",
            "candidate_id": "cand-mcp-01",
            "issue": "py-01",
            "source": {"path": "app.py", "line": 2, "symbol": "run", "kind": "param", "control": "c"},
            "sink": {"path": "app.py", "line": 2, "symbol": "os.system", "kind": "rce", "effect": "e"},
            "steps": [
                {"path": "app.py", "line": 2, "role": "source", "note": "n1"},
                {"path": "app.py", "line": 2, "role": "sink", "note": "n2"},
            ],
            "guard_analysis": "none",
            "impact_claim": "RCE",
            "open_questions": [],
            "provenance": {"hunt_tasks": [claim["task_id"]]},
        }
        receipt = adapter.submit(
            "run-mcp",
            claim["attempt_id"],
            dict(_RESULT_TEMPLATE, task_id=claim["task_id"], attempt_id=claim["attempt_id"], records=[candidate]),
        )
        self.assertTrue(receipt["ok"])

        verify_rows = conn.execute("SELECT task_id, kind, priority FROM tasks WHERE kind = 'verify'").fetchall()
        self.assertEqual(len(verify_rows), 1)
        self.assertGreater(verify_rows[0]["priority"], 20)
        conn.close()


if __name__ == "__main__":
    unittest.main()
