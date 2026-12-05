"""Verify-unit context ranges must stay inside the frozen manifest bounds.

2026-12-05 live run: a candidate claimed a sink near EOF; the ±5 context
window produced `line_end=49` on a 45-line file, the packet carried the
out-of-bounds range, and the manifest-bounds validator correctly rejected the
derived coverage. The unit builder now clamps to the manifest line counts.
"""

import unittest

from auditkit.app.service import AuditService

SPEC = {
    "schema_version": "2.1",
    "task_kind": "verify",
    "snapshot_id": "snp-clamp",
    "input": {
        "candidate": {
            "candidate_id": "cand-clamp-1",
            "source": {"path": "app.py", "line": 10},
            "sink": {"path": "app.py", "line": 44},
        }
    },
}


class TestVerifyUnitRangeClamp(unittest.TestCase):

    def test_context_window_clamped_to_line_count(self):
        unit = AuditService._verify_unit_from_spec(
            SPEC,
            snapshot_paths=["app.py"],
            line_counts={"app.py": 45},
        )
        ends = [r["line_end"] for r in unit["ranges"] if r["path"] == "app.py"]
        self.assertTrue(ends, "candidate endpoints must contribute ranges")
        for e in ends:
            self.assertLessEqual(e, 45, f"range end {e} exceeds file line_count 45")

    def test_sink_at_eof_clamps_window(self):
        spec = {
            "schema_version": "2.1",
            "task_kind": "verify",
            "snapshot_id": "snp-clamp",
            "input": {
                "candidate": {
                    "candidate_id": "cand-clamp-2",
                    "source": {"path": "app.py", "line": 1},
                    "sink": {"path": "app.py", "line": 45},
                }
            },
        }
        unit = AuditService._verify_unit_from_spec(
            spec,
            snapshot_paths=["app.py"],
            line_counts={"app.py": 45},
        )
        for r in unit["ranges"]:
            self.assertLessEqual(r["line_end"], 45)
            self.assertGreaterEqual(r["line_start"], 1)

    def test_unknown_line_count_keeps_previous_behavior(self):
        # Without manifest line counts the builder cannot clamp -- it must not
        # crash and must still produce ranges (honest fallback).
        unit = AuditService._verify_unit_from_spec(
            SPEC,
            snapshot_paths=["app.py"],
        )
        self.assertTrue(unit["ranges"])


if __name__ == "__main__":
    unittest.main()
