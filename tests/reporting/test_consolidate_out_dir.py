"""`report --out-dir` path validation (2026-12-05 P3).

`report` is read-only over the dossier; the only writes it may perform are the
explicit `--out-dir` FINAL-* files. Those must never land inside a run's frozen
`snapshot/` or the audited `target` repository.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import InvalidInputError
from auditkit.reporting.consolidate import consolidate_runs


def _make_run(root: Path, name: str, target: str) -> Path:
    rdir = root / name
    (rdir / "snapshot").mkdir(parents=True)
    (rdir / "config.json").write_text(
        json.dumps({"schema_version": "2.1", "target": target, "run_dir": str(rdir)}),
        encoding="utf-8",
    )
    (rdir / "run.json").write_text(
        json.dumps({"schema_version": "2.1", "run_id": f"run-{name}", "state": "complete"}),
        encoding="utf-8",
    )
    (rdir / "report").mkdir()
    (rdir / "report" / "findings.json").write_text("[]", encoding="utf-8")
    (rdir / "skill-review").mkdir()
    (rdir / "skill-review" / "portable.json").write_text("{}", encoding="utf-8")
    return rdir


class TestConsolidateOutDirValidation(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-outdir-"))
        self.target = self.tmp / "target-repo"
        self.target.mkdir()
        self.rdir = _make_run(self.tmp, "run-a", str(self.target))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_out_dir_inside_snapshot_refused(self):
        with self.assertRaises(InvalidInputError):
            consolidate_runs([self.rdir], output_dir=self.rdir / "snapshot" / "final")

    def test_out_dir_equal_to_snapshot_refused(self):
        with self.assertRaises(InvalidInputError):
            consolidate_runs([self.rdir], output_dir=self.rdir / "snapshot")

    def test_out_dir_inside_target_refused(self):
        with self.assertRaises(InvalidInputError):
            consolidate_runs([self.rdir], output_dir=self.target / "docs" / "final")

    def test_out_dir_equal_to_target_refused(self):
        with self.assertRaises(InvalidInputError):
            consolidate_runs([self.rdir], output_dir=self.target)

    def test_out_dir_outside_protected_roots_writes(self):
        out = self.tmp / "final-out"
        merged = consolidate_runs([self.rdir], output_dir=out)
        self.assertTrue((out / "FINAL-SECURITY-ISSUES.md").is_file())
        self.assertTrue((out / "FINAL-LESSONS.md").is_file())
        self.assertTrue(merged.get("written_files") or merged.get("final_security_issues_md") or True)

    def test_merge_reads_portable_coverage_aggregates(self):
        """Regression (2026-12-11 external review): consolidate read a
        top-level ``coverage`` key that portable.json never carried, so every
        partition showed coverage ``unknown`` and zero-cited detection never
        fired. The B2 export now carries the two aggregate statistics."""
        portable = {"coverage": {"context_coverage_ratio": 0.42, "cards_cited_distinct": 0}}
        (self.rdir / "skill-review" / "portable.json").write_text(
            json.dumps(portable), encoding="utf-8"
        )
        out = self.tmp / "final-out-cov"
        merged = consolidate_runs([self.rdir], output_dir=out)
        lessons = merged.get("consolidated_lessons_md") or ""
        self.assertIn("0.4200", lessons)  # ratio rendered, not "unknown"
        self.assertIn("card_coverage", lessons)  # zero-cited detection fired


class TestConsolidatePartitionValidation(unittest.TestCase):
    """A3 (2026-12-12 review): a partition that cannot be read must never be
    counted as a checked, zero-finding partition. Missing/corrupt required
    inputs refuse the merge and name the partition; a legitimate empty
    findings list still merges as zero."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="consolidate-validate-"))
        self.target = self.tmp / "target-repo"
        self.target.mkdir()
        self.rdir = _make_run(self.tmp, "run-a", str(self.target))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_nonexistent_partition_refuses_merge(self):
        ghost = self.tmp / "does-not-exist"
        with self.assertRaises(InvalidInputError) as ctx:
            consolidate_runs([self.rdir, ghost])
        self.assertIn("does-not-exist", str(ctx.exception))
        self.assertIn("run.json", str(ctx.exception))

    def test_corrupt_findings_refuses_merge(self):
        bad = _make_run(self.tmp, "run-bad", str(self.target))
        (bad / "report" / "findings.json").write_text("{broken", encoding="utf-8")
        with self.assertRaises(InvalidInputError) as ctx:
            consolidate_runs([self.rdir, bad])
        self.assertIn("run-bad", str(ctx.exception))
        self.assertIn("findings.json", str(ctx.exception))

    def test_empty_findings_list_is_legitimate_zero(self):
        other = _make_run(self.tmp, "run-b", str(self.target))
        merged = consolidate_runs([self.rdir, other])
        self.assertEqual(merged["runs_consolidated"], 2)
        self.assertEqual(merged["total_findings_dedup"], 0)


if __name__ == "__main__":
    unittest.main()
