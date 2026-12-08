"""Repair-context injection for requeued tasks (`RUN-LESSONS sf-006`).

Driver-mode requeues give the task a NEW attempt whose worker previously had
no visibility into why the last submission was rejected -- so it redid the
full analysis and re-violated the contract (a real-target run saw ~18% of
dispatches as such re-runs). The packet publisher now appends the latest
rejection log as a repair section so the dispatch fixes the contract, not
the analysis.
"""

import json
import tempfile
import unittest
from pathlib import Path

from auditkit.app.service import AuditService


class TestRepairContext(unittest.TestCase):
    def setUp(self):
        self.run = Path(tempfile.mkdtemp(prefix="repair-ctx-"))
        self.task = "task-abc123"

    def tearDown(self):
        import shutil

        shutil.rmtree(self.run, ignore_errors=True)

    def _write_rejection(self, attempt, recorded_at, count=1):
        d = self.run / "tasks" / self.task / "attempts" / attempt
        d.mkdir(parents=True, exist_ok=True)
        (d / "validation.json").write_text(
            json.dumps(
                {
                    "task_id": self.task,
                    "attempt_id": attempt,
                    "recorded_at": recorded_at,
                    "rejection_count": count,
                    "violations": [{"path": "records", "message": "missing cards_cited"}],
                    "raw_payload": {"kind": "hunt", "records": "not-a-list"},
                }
            )
        )

    def test_latest_rejection_wins(self):
        self.assertIsNone(AuditService._latest_repair_context(self.run, self.task))
        self._write_rejection("att-1", "2026-12-06T00:00:00+00:00", count=1)
        self._write_rejection("att-2", "2026-12-07T00:00:00+00:00", count=2)
        ctx = AuditService._latest_repair_context(self.run, self.task)
        self.assertEqual(ctx["rejected_attempt_id"], "att-2")
        self.assertEqual(ctx["rejection_count"], 2)
        self.assertIn("not-a-list", ctx["prior_output_excerpt"])
        self.assertEqual(len(ctx["violations"]), 1)
        # Corrupt sibling files are skipped, not fatal.
        bad = self.run / "tasks" / self.task / "attempts" / "att-x" / "validation.json"
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_text("{not json")
        self.assertEqual(AuditService._latest_repair_context(self.run, self.task)["rejected_attempt_id"], "att-2")

    def test_rendered_section_is_actionable(self):
        self._write_rejection("att-1", "2026-12-06T00:00:00+00:00")
        ctx = AuditService._latest_repair_context(self.run, self.task)
        section = AuditService._render_repair_section(ctx)
        self.assertIn("<repair_context>", section)
        self.assertIn("REJECTED", section)
        self.assertIn("missing cards_cited", section)
        self.assertIn("not-a-list", section)

    def test_prior_output_excerpt_is_bounded(self):
        # 100k-char raw payload -> 4000-char excerpt keeps the packet prompt bounded.
        d = self.run / "tasks" / self.task / "attempts" / "att-big"
        d.mkdir(parents=True, exist_ok=True)
        (d / "validation.json").write_text(
            json.dumps(
                {
                    "task_id": self.task,
                    "attempt_id": "att-big",
                    "recorded_at": "2026-12-06T00:00:00+00:00",
                    "violations": [],
                    "raw_payload": {"blob": "x" * 100000},
                }
            )
        )
        ctx = AuditService._latest_repair_context(self.run, self.task)
        self.assertEqual(len(ctx["prior_output_excerpt"]), 4000)


if __name__ == "__main__":
    unittest.main()
