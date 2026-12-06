"""Tests for host capability detection, doctor, safety acceptance, and MCP four tools (v2.1)."""

import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from auditkit.app.service import AuditService
from auditkit.contracts.errors import (
    PathEscapeError,
    SafetyApprovalRequiredError,
)
from auditkit.hosts.capabilities import Capability
from auditkit.hosts.doctor import Doctor
from auditkit.hosts.mcp_adapter import MCPServer
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import BudgetLedger
from auditkit.ledger.db import get_db_connection, init_database
from auditkit.ledger.task_queue import TaskQueue

SKILL_DIR = Path("/root/polyglot-audit/skill")


class TestHosts(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = Path(self.temp_dir) / "events.db"
        init_database(self.db_path)
        self.conn = get_db_connection(self.db_path)

        self.run_id = "run-mcp-test"
        self.conn.execute(
            """
            INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at)
            VALUES (?, 'snp-01', 'active', '2.1', '2.1.0', '2.1.0', 'cfg', 0, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
            """,
            (self.run_id,),
        )
        BudgetLedger(self.conn).init_three_buckets(
            self.run_id, bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=2
        )

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.temp_dir)

    def test_doctor_probe(self):
        doc = Doctor()
        caps = doc.probe(probe_cli=False)
        self.assertTrue(len(caps) >= 3)
        adapters = [c["adapter"] for c in caps]
        self.assertIn("python_core", adapters)
        self.assertIn("claude_cli", adapters)
        self.assertIn("codex_cli", adapters)

    def test_safety_acceptance_enforcement(self):
        cap = Capability("test_host", "2.1")
        with self.assertRaises(SafetyApprovalRequiredError):
            cap.verify_safety_policy({"user_approved": False})
        cap.verify_safety_policy({"user_approved": True})

    def test_mcp_four_tools_and_strict_artifact_id(self):
        queue = TaskQueue(self.conn)
        queue.enqueue(
            self.run_id,
            "hunt:u1",
            "hunt",
            {"schema_version": "2.1", "task_kind": "hunt", "snapshot_id": "snp-01", "unit": {"unit_id": "u1", "ranges": []}},
        )

        server = MCPServer(self.temp_dir, AuditService(SKILL_DIR))

        # Tool 1: next (token omitted from stdout DTO; 0600 claim.json on disk)
        res_next = server.handle_call("next", {"run_id": self.run_id, "batch_size": 1})
        self.assertEqual(len(res_next["claims"]), 1)
        claim = res_next["claims"][0]
        self.assertNotIn("claim_token", claim)
        claim_file = Path(self.temp_dir) / "tasks" / claim["task_id"] / "attempts" / claim["attempt_id"] / "claim.json"
        self.assertTrue(claim_file.is_file())
        self.assertEqual(stat.S_IMODE(claim_file.stat().st_mode), 0o600)

        # Tool 2: submit
        res_submit = server.handle_call("submit", {
            "run_id": self.run_id,
            "attempt_id": claim["attempt_id"],
            "result": {
                "schema_version": "2.1",
                "task_id": claim["task_id"],
                "attempt_id": claim["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "records": [],
                "overflow": [],
                "coverage": [],
            },
        })
        self.assertTrue(res_submit["ok"])

        # Tool 3: status
        res_status = server.handle_call("status", {"run_id": self.run_id})
        self.assertEqual(res_status["state"], "active")

        # Tool 4: read_artifact strictly by registered artifact_id
        receipt = ArtifactManager(self.temp_dir, self.conn).publish_artifact(
            self.run_id, "report", "report/summary.txt", b"Audit summary"
        )
        res_art = server.handle_call("read_artifact", {"run_id": self.run_id, "artifact_id": receipt["artifact_id"]})
        self.assertEqual(res_art["content"], "Audit summary")

        # Arbitrary path / relative_path reads forbidden (`SWR21-016`)
        for bad_args in (
            {"run_id": self.run_id, "relative_path": "report/summary.txt"},
            {"run_id": self.run_id, "artifact_id": "events.db"},
            {"run_id": self.run_id, "artifact_id": "../outside.txt"},
        ):
            with self.assertRaises(PathEscapeError):
                server.handle_call("read_artifact", bad_args)


if __name__ == "__main__":
    unittest.main()
