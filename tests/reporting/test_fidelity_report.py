"""tools/fidelity_report.py cross-run fidelity disclosure (SWR21-024 tools family,
SDR21-036/042 L4 support).

Covers: per-run collection from dossier files only (run.json fidelity matrix,
report/findings.json, lessons.md telemetry), verdict counts per listed
language, null+reason honesty for missing inputs, and per-tier aggregation.
Never asserts detection outcomes -- structure and honesty only.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL = REPO_ROOT / "tools" / "fidelity_report.py"

FINDINGS = [
    {"verdict": "confirmed", "languages": ["python"]},
    {"verdict": "needs_validation", "languages": ["python"]},
    {"verdict": "rejected", "languages": ["ruby", "python"]},
    {"verdict": "unverified", "languages": ["ruby"]},
    # Unknown verdict must not be counted into any closed bucket.
    {"verdict": "weird", "languages": ["python"]},
]


def _make_run(root: Path, name: str, fidelity: dict, findings, tokens_line=None) -> Path:
    run_dir = root / name
    (run_dir / "report").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_id": f"run-{name}",
                "parse_fidelity_matrix": fidelity,
                "denominators": {"snapshot_total": {"files": 3, "lines": 30, "units": 2}},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "report" / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    if tokens_line:
        (run_dir / "report" / "lessons.md").write_text(
            f"some header\n- **[telemetry]** `total_tokens={tokens_line}` | `cards_cited=1/150`\n",
            encoding="utf-8",
        )
    return run_dir


def _run_tool(args):
    return subprocess.run(
        [sys.executable, "-I", str(TOOL)] + args,
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestFidelityReport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fid-rep-"))
        self.run_a = _make_run(
            self.tmp, "alpha",
            {"python": {"fidelity": "ast_exact", "platform_base": "python"},
             "ruby": {"fidelity": "heuristic_regex", "platform_base": "ruby"}},
            FINDINGS, tokens_line="12345",
        )
        self.run_b = _make_run(
            self.tmp, "beta",
            {"python": {"fidelity": "tool_assisted", "platform_base": "python"}},
            [{"verdict": "confirmed", "languages": ["python"]}],
        )

    def test_per_run_counts_and_null_honesty(self):
        proc = _run_tool([str(self.run_a)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        entry = report["runs"][0]
        self.assertEqual(entry["run_id"], "run-alpha")
        self.assertEqual(entry["tokens_total"], 12345)
        py = entry["languages"]["python"]
        self.assertEqual(py["fidelity"], "ast_exact")
        # confirmed=1, needs_validation=1, rejected=1 (shared with ruby),
        # unverified=0; the unknown verdict is not counted.
        self.assertEqual(py["findings"], {
            "confirmed": 1, "needs_validation": 1, "rejected": 1, "unverified": 0,
        })
        self.assertAlmostEqual(py["needs_validation_share"], 1 / 3, places=4)
        ruby = entry["languages"]["ruby"]
        self.assertEqual(ruby["fidelity"], "heuristic_regex")
        self.assertEqual(ruby["findings"]["rejected"], 1)
        self.assertEqual(entry["findings_total"], 5)

    def test_missing_lessons_yields_null_with_reason(self):
        proc = _run_tool([str(self.run_b)])
        entry = json.loads(proc.stdout)["runs"][0]
        self.assertIsNone(entry["tokens_total"])
        self.assertIn("lessons.md", entry["tokens_reason"])

    def test_missing_findings_list_yields_null_not_zero(self):
        run_dir = self.tmp / "gamma"
        (run_dir / "report").mkdir(parents=True)
        (run_dir / "run.json").write_text(
            json.dumps({"run_id": "run-gamma", "parse_fidelity_matrix": {}}), encoding="utf-8"
        )
        (run_dir / "report" / "findings.json").write_text(
            json.dumps({"not": "a list"}), encoding="utf-8"
        )
        proc = _run_tool([str(run_dir)])
        entry = json.loads(proc.stdout)["runs"][0]
        self.assertIsNone(entry["findings_total"])
        self.assertIn("findings list", entry["findings_reason"])

    def test_aggregate_groups_by_fidelity_tier(self):
        proc = _run_tool([str(self.run_a), str(self.run_b)])
        agg = json.loads(proc.stdout)["aggregate_by_fidelity"]
        # python appears in ast_exact (alpha) and tool_assisted (beta); ruby in
        # heuristic_regex. Tiers are independent sums.
        self.assertEqual(set(agg), {"ast_exact", "tool_assisted", "heuristic_regex"})
        self.assertEqual(agg["ast_exact"]["findings"]["confirmed"], 1)
        self.assertEqual(agg["tool_assisted"]["findings"]["confirmed"], 1)
        self.assertEqual(agg["heuristic_regex"]["findings"]["rejected"], 1)
        self.assertEqual(agg["ast_exact"]["tokens_total"], 12345)
        self.assertIsNone(agg["tool_assisted"]["tokens_total"])

    def test_out_dir_writes_both_artifacts(self):
        out_dir = self.tmp / "out"
        proc = _run_tool([str(self.run_a), "--out", str(out_dir)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((out_dir / "fidelity_report.json").is_file())
        md = (out_dir / "fidelity_report.md").is_file()
        self.assertTrue(md)
        text = (out_dir / "fidelity_report.md").read_text(encoding="utf-8")
        self.assertIn("No ranking", text)
        self.assertIn("Aggregate by fidelity tier", text)

    def test_disclaimer_present_in_json(self):
        proc = _run_tool([str(self.run_a)])
        report = json.loads(proc.stdout)
        self.assertIn("No ranking", report["disclaimer"])
        self.assertIn("null means", report["disclaimer"])


if __name__ == "__main__":
    unittest.main()
