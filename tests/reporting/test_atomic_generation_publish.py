"""A2: single-commit-point generation publication (2026-12-12 review).

The ledger transaction — not any file rename — is the commit point. These
tests pin the fault-injection acceptance: a DB-commit failure leaves the
previous generation fully intact with only an invisible staging dir behind;
a crash mid legacy-mirror leaves the authoritative generation-dir copy
consistent for readers; resolution always prefers the committed generation.
"""

import os
import unittest
from pathlib import Path
from unittest import mock

from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.db import get_db_connection, init_database

from tests.reporting.test_reporting import (
    ReportingTestBase,
    sample_cost_metrics,
    sample_coverage_summary,
    sample_findings,
)


class TestAtomicGenerationPublish(ReportingTestBase):

    def _latest_generation(self):
        row = self.conn.execute(
            "SELECT generation, report_generation_id FROM artifacts "
            "WHERE run_id = ? ORDER BY report_generation_id DESC, rowid DESC LIMIT 1",
            (self.run_id,),
        ).fetchone()
        return (str(row["generation"]), int(row["report_generation_id"])) if row else (None, 0)

    def test_db_tx_failure_leaves_previous_generation_intact(self):
        self.generate()
        gen1, rep1 = self._latest_generation()
        self.assertIsNotNone(gen1)
        report_before = (self.rep_dir / "REPORT.md").read_text(encoding="utf-8")

        real_register = ArtifactManager.register_staged_artifact
        calls = {"n": 0}

        def failing_register(mgr, run_id, kind, rel, content, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("injected mid-transaction failure")
            return real_register(mgr, run_id, kind, rel, content, **kwargs)

        with mock.patch.object(ArtifactManager, "register_staged_artifact", failing_register):
            with self.assertRaises(OSError):
                self.generate()

        gen2, rep2 = self._latest_generation()
        self.assertEqual((gen2, rep2), (gen1, rep1), "failed commit must not advance the ledger")
        self.assertEqual(
            (self.rep_dir / "REPORT.md").read_text(encoding="utf-8"),
            report_before,
            "legacy mirror must still be the previous generation",
        )
        staging_leftovers = [
            p for p in self.rep_dir.rglob("*")
            if p.name.startswith(".tmp-stage-")
        ]
        self.assertEqual(staging_leftovers, [], "staging temps must be cleaned up")

    def test_mid_mirror_crash_leaves_authoritative_consistent(self):
        self.generate()
        gen1, _ = self._latest_generation()
        real_replace = os.replace
        calls = {"n": 0}

        def flaky_replace(src, dst):
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("injected crash mid legacy mirror")
            return real_replace(src, dst)

        with mock.patch("auditkit.reporting.generator.os.replace", side_effect=flaky_replace):
            self.generate()  # mirror is best-effort: swallowed, commit stands

        gen2, rep2 = self._latest_generation()
        self.assertNotEqual(gen2, gen1, "the committed generation must advance")
        # The authoritative copy verifies against the ledger even though the
        # legacy mirror is partial.
        art = ArtifactManager(self.temp_dir, self.conn)
        art.verify_artifacts(self.run_id)
        gen_dir_report = Path(self.temp_dir) / "report" / "generations" / gen2 / "report" / "REPORT.md"
        self.assertTrue(gen_dir_report.is_file())
        self.assertIn(gen2, gen_dir_report.read_text(encoding="utf-8"))

    def test_reader_resolution_prefers_committed_generation(self):
        self.generate()
        gen2, _ = self._latest_generation()
        self.generate()  # second generation; mirror completed for both
        gen3, _ = self._latest_generation()
        self.assertNotEqual(gen3, gen2)

        # Tamper the LEGACY mirror to still carry the old generation: a
        # reader resolving via the ledger must see the committed content.
        legacy = self.rep_dir / "REPORT.md"
        legacy.write_text(
            legacy.read_text(encoding="utf-8").replace(gen3, gen2),
            encoding="utf-8",
        )
        row = self.conn.execute(
            "SELECT artifact_id FROM artifacts WHERE run_id = ? AND relative_path = 'report/REPORT.md' "
            "ORDER BY report_generation_id DESC LIMIT 1",
            (self.run_id,),
        ).fetchone()
        art = ArtifactManager(self.temp_dir, self.conn)
        content = art.read_published_bytes(self.run_id, row["artifact_id"]).decode("utf-8")
        self.assertIn(gen3, content)
        self.assertNotIn(gen2, content.replace(gen3, ""))


if __name__ == "__main__":
    unittest.main()
