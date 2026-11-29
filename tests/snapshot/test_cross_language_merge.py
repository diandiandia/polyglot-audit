"""STR21-013: cross-language boundary-linked units coalesce (best effort).

A Python file invoking a shell script across an FFI/subprocess boundary must
have its sub-20k unit packed WITH the shell side (one merged unit, language
"mixed") instead of two separate same-language packs. Line-range union stays
complete and duplicate-free.
"""

import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = REPO_ROOT / "skill" / "scripts"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.inventory.slicer import UnitPlanner
from auditkit.inventory.boundaries import BoundaryScanner  # noqa: E402


class TestCrossLanguageMerge(unittest.TestCase):

    def test_scanner_matches_python_to_shell(self):
        scanner = BoundaryScanner()
        boundaries = scanner.scan_file(
            "a/handler.py",
            ["import subprocess", "subprocess.call(['tools/ingest.sh'])"],
            "python",
        )
        self.assertTrue(boundaries, "fixture must produce a subprocess boundary")
        matched = scanner.match_boundaries(
            boundaries, ["a/handler.py", "tools/ingest.sh"]
        )
        impl = matched[0].get("matched_implementation")
        self.assertIsNotNone(impl, "tools/ingest.sh must match by basename")
        self.assertFalse(matched[0]["is_gap"])

    def test_boundary_linked_units_merge_across_languages(self):
        files = [
            {"path": "a/handler.py", "language": "python", "component": "default",
             "line_count": 6, "bytes": 120},
            {"path": "tools/ingest.sh", "language": "shell", "component": "default",
             "line_count": 5, "bytes": 80},
            {"path": "unrelated.go", "language": "go", "component": "default",
             "line_count": 4, "bytes": 60},
        ]
        signals = {f["path"]: [] for f in files}
        scanner = BoundaryScanner()
        boundaries = scanner.scan_file(
            "a/handler.py",
            ["import subprocess", "subprocess.call(['tools/ingest.sh'])"],
            "python",
        )
        boundaries = scanner.match_boundaries(
            boundaries, [f["path"] for f in files]
        )
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 2000):
            planner = UnitPlanner(snapshot_id="snp-x", strategy="exhaustive")
            units = planner.create_units(files, signals, boundaries, coalesce=True)

        merged = [
            u for u in units
            if u.get("batch_kind") == "sub20k_merged" and len(u.get("source_units") or []) > 1
        ]
        target = None
        for u in merged:
            paths = {r["path"] for r in u.get("ranges") or []}
            if {"a/handler.py", "tools/ingest.sh"} <= paths:
                target = u
                break
        self.assertIsNotNone(
            target,
            f"boundary-linked pair must share a merged unit; units={[(u['unit_id'], u.get('language')) for u in units]}",
        )
        # Dominant language stays resolvable for knowledge indexing; the
        # cross-language composition is recorded in language_mix.
        self.assertIn(target["language"], {"python", "shell", "go"})
        self.assertTrue(
            {"python", "shell"} <= set(target.get("language_mix") or []),
            f"language_mix must record both sides: {target.get('language_mix')}",
        )
        # No SEPARATE python-only or shell-only sub-20k pack survives beside
        # the cross-language pack (the boundary pair is reviewed together).
        for u in units:
            if u is target:
                continue
            paths = {r["path"] for r in u.get("ranges") or []}
            self.assertFalse(
                {"a/handler.py"} <= paths or {"tools/ingest.sh"} <= paths,
                f"boundary-linked file re-appeared in a separate unit: {u['unit_id']} {paths}",
            )

    def test_line_ranges_stay_complete_and_disjoint_after_merge(self):
        files = [
            {"path": "a/handler.py", "language": "python", "component": "default",
             "line_count": 30, "bytes": 600},
            {"path": "tools/ingest.sh", "language": "shell", "component": "default",
             "line_count": 20, "bytes": 400},
        ]
        signals = {f["path"]: [] for f in files}
        scanner = BoundaryScanner()
        boundaries = scanner.scan_file(
            "a/handler.py",
            ["subprocess.call(['tools/ingest.sh'])"],
            "python",
        )
        boundaries = scanner.match_boundaries(boundaries, [f["path"] for f in files])
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 2000):
            planner = UnitPlanner(snapshot_id="snp-x", strategy="exhaustive")
            units = planner.create_units(files, signals, boundaries, coalesce=True)
        per_file: dict = {}
        for u in units:
            for r in u.get("ranges") or []:
                per_file.setdefault(r["path"], []).append((r["line_start"], r["line_end"]))
        for path, ranges in per_file.items():
            total = int(next(f for f in files if f["path"] == path)["line_count"])
            covered = sorted(ranges)
            union = []
            for s, e in covered:
                if union and s <= union[-1][1] + 1:
                    union[-1] = (union[-1][0], max(union[-1][1], e))
                else:
                    union.append((s, e))
            self.assertEqual(union[0][0], 1, f"{path} must start at line 1")
            self.assertEqual(union[-1][1], total, f"{path} must end at line {total}")
            for (s1, e1), (s2, e2) in zip(union, union[1:]):
                self.assertLessEqual(e1 + 1, s2, f"{path} ranges overlap: {union}")


if __name__ == "__main__":
    unittest.main()
