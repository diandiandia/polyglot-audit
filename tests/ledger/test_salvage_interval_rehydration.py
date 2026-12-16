"""2026-12-15 review (salvage blind spot): coverage_intervals is a
direct-write projection that event replay does NOT rebuild. A salvaged run
whose interval rows were damaged would misread every planned range as unmet
(G1 / patch-holes both consume the projection). The projection is now
rehydrated from the on-disk receipts (tasks/<id>/result.json) during
salvage — insert-only, deduplicated, malformed receipts counted honestly.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.app.service import AuditAppService
from auditkit.ledger.db import get_db_connection, init_database

from tests.e2e.test_pipeline_closure import FIXTURES_APP, SKILL_DIR


def _result_file(task_id, attempt_id, coverage):
    return {
        "schema_version": "2.1",
        "task_id": task_id,
        "attempt_id": attempt_id,
        "kind": "hunt",
        "cards_cited": ["other:unit-test"],
        "coverage": coverage,
        "records": [],
        "overflow": [],
    }


class TestSalvageIntervalRehydration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)
        init_database(self.temp_dir / "events.db")
        self.conn = get_db_connection(self.temp_dir / "events.db")
        self.addCleanup(self.conn.close)
        # coverage_intervals.run_id references runs(run_id)
        self.conn.execute(
            "INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at) "
            "VALUES ('run-under-test', 'snp-x', 'salvaging', '2.1', '2.1.0', '2.1-x', 'cfg', 1, '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')"
        )
        self.conn.commit()
        self.svc = AuditAppService(SKILL_DIR)

    def _coverage_entry(self, unit, path, start, end):
        return {
            "schema_version": "2.1",
            "snapshot_id": "snp-x",
            "unit_id": unit,
            "dimension": "context_supplied",
            "ranges": [{"path": path, "line_start": start, "line_end": end}],
        }

    def test_rehydrates_from_receipts_and_is_idempotent(self):
        run_id = "run-under-test"
        tasks = self.temp_dir / "tasks"
        (tasks / "task-good").mkdir(parents=True)
        (tasks / "task-good" / "result.json").write_text(json.dumps(_result_file(
            "task-good", "att-1",
            [self._coverage_entry("unit-a", "src/a.c", 10, 20),
             self._coverage_entry("unit-a", "src/a.c", 30, 40)],
        )), encoding="utf-8")
        (tasks / "task-bad").mkdir(parents=True)
        (tasks / "task-bad" / "result.json").write_text("{not json", encoding="utf-8")
        (tasks / "task-noatt").mkdir(parents=True)
        (tasks / "task-noatt" / "result.json").write_text(json.dumps(
            {"task_id": "t", "coverage": []}), encoding="utf-8")

        stats = self.svc._rehydrate_coverage_intervals(self.conn, run_id, self.temp_dir)
        self.assertEqual(stats["intervals_rehydrated"], 2)
        self.assertEqual(stats["tasks_read"], 1)
        self.assertEqual(stats["malformed_skipped"], 2)  # bad json + missing attempt_id

        rows = list(self.conn.execute(
            "SELECT path, start_line, end_line, attempt_id FROM coverage_intervals WHERE run_id = ? ORDER BY start_line",
            (run_id,),
        ))
        self.assertEqual([(r["path"], r["start_line"], r["end_line"]) for r in rows],
                         [("src/a.c", 10, 20), ("src/a.c", 30, 40)])
        self.assertTrue(all(r["attempt_id"] == "att-1" for r in rows))

        # Idempotent: a second pass adds nothing.
        stats2 = self.svc._rehydrate_coverage_intervals(self.conn, run_id, self.temp_dir)
        self.assertEqual(stats2["intervals_rehydrated"], 0)

    def test_partial_damage_keeps_intact_rows(self):
        run_id = "run-under-test"
        # One row survived the corruption; rehydration must not duplicate it.
        self.conn.execute(
            "INSERT INTO coverage_intervals (run_id, snapshot_id, unit_id, path, dimension, start_line, end_line, attempt_id, source, confidence) "
            "VALUES (?, 'snp-x', 'unit-a', 'src/kept.c', 'context_supplied', 1, 5, 'att-0', 'submit', 'exact')",
            (run_id,),
        )
        self.conn.commit()
        tasks = self.temp_dir / "tasks"
        (tasks / "task-k").mkdir(parents=True)
        (tasks / "task-k" / "result.json").write_text(json.dumps(_result_file(
            "task-k", "att-0",
            [{"schema_version": "2.1", "snapshot_id": "snp-x", "unit_id": "unit-a",
              "dimension": "context_supplied",
              "ranges": [{"path": "src/kept.c", "line_start": 1, "line_end": 5}]}],
        )), encoding="utf-8")
        stats = self.svc._rehydrate_coverage_intervals(self.conn, run_id, self.temp_dir)
        self.assertEqual(stats["intervals_rehydrated"], 0, "surviving row must be kept, not duplicated")


if __name__ == "__main__":
    unittest.main()
