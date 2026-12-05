"""Worker coverage claims are clamped to the frozen manifest at acceptance.

Workers that read a file to EOF systematically report `line_count + 1` (the
position after the final newline). Coverage is bookkeeping, not evidence:
clamp the bounds to the frozen manifest instead of rejecting honest
"read to EOF" claims (2026-12-05 live run, four quarantines).
"""

import unittest

from auditkit.app.service import AuditService


class TestCoverageEofNormalization(unittest.TestCase):

    def test_eof_off_by_one_clamped(self):
        worker_result = {
            "schema_version": "2.1",
            "kind": "hunt",
            "coverage": [
                {
                    "schema_version": "2.1",
                    "snapshot_id": "snp-x",
                    "unit_id": "u-x",
                    "dimension": "context_supplied",
                    "ranges": [
                        {"path": "a.py", "line_start": 130, "line_end": 136},
                        {"path": "b.py", "line_start": 1, "line_end": 10},
                    ],
                }
            ],
        }
        manifest = {
            "files": [
                {"path": "a.py", "line_count": 135, "sha256": "x"},
                {"path": "b.py", "line_count": 100, "sha256": "y"},
            ]
        }
        AuditService._normalize_coverage_bounds(worker_result, manifest)
        ranges = worker_result["coverage"][0]["ranges"]
        self.assertEqual(ranges[0]["line_end"], 135)
        self.assertEqual(ranges[0]["line_start"], 130)
        self.assertEqual(ranges[1]["line_end"], 10)

    def test_fully_out_of_bounds_range_clamped_to_last_line(self):
        worker_result = {
            "coverage": [
                {"ranges": [{"path": "a.py", "line_start": 200, "line_end": 210}]}
            ]
        }
        manifest = {"files": [{"path": "a.py", "line_count": 135, "sha256": "x"}]}
        AuditService._normalize_coverage_bounds(worker_result, manifest)
        rng = worker_result["coverage"][0]["ranges"][0]
        self.assertLessEqual(rng["line_end"], 135)
        self.assertLessEqual(rng["line_start"], rng["line_end"])


if __name__ == "__main__":
    unittest.main()
