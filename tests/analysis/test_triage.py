"""DSR-060: strong-signal triage records, overflow, and review state machine."""

import unittest

from auditkit.analysis.triage import StrongSignalTriage, triage_strong_signals
from auditkit.contracts.errors import InvalidInputError


def _hits(n: int) -> list:
    return [
        {
            "signal_id": f"sig-{i}",
            "kind": "sink",
            "strength": 3,
            "path": f"app/mod{i}.py",
            "line": i + 1,
        }
        for i in range(n)
    ]


class TestStrongSignalTriage(unittest.TestCase):

    def test_sparse_records_with_explicit_dispositions(self):
        triage = StrongSignalTriage(max_records=10)
        result = triage.triage_signals(
            _hits(3),
            dispositions={"sig-0": "candidate_created", "sig-1": "dismissed"},
        )
        records = result["records"]
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["disposition"], "candidate_created")
        self.assertEqual(records[1]["disposition"], "dismissed")
        # Undispositioned strong signals stay pending, never silently dismissed
        self.assertEqual(records[2]["disposition"], "pending")
        self.assertFalse(records[2]["reviewed"])
        self.assertEqual(result["overflow"], [])
        self.assertEqual(result["stats"]["candidate_created"], 1)
        self.assertEqual(result["stats"]["dismissed"], 1)
        self.assertEqual(result["stats"]["pending"], 1)
        self.assertEqual(result["stats"]["reviewed"], 0)

    def test_capacity_overflow_record_mirrors_hunter_pattern(self):
        triage = StrongSignalTriage(max_records=2)
        result = triage.triage_signals(_hits(5))
        self.assertEqual(len(result["records"]), 2)
        self.assertEqual(len(result["overflow"]), 1)
        overflow = result["overflow"][0]
        self.assertEqual(overflow["dimension"], "triage")
        self.assertEqual(overflow["estimated_count"], 3)
        self.assertIn("cap 2", overflow["reason"])
        self.assertEqual(result["stats"]["overflowed"], 3)

    def test_pending_signal_cannot_be_marked_reviewed(self):
        triage = StrongSignalTriage()
        result = triage.triage_signals(_hits(1))
        record = result["records"][0]
        with self.assertRaises(InvalidInputError):
            triage.mark_reviewed(record)
        self.assertFalse(record["reviewed"])
        self.assertEqual(triage.compute_stats([record])["reviewed"], 0)

    def test_decided_signal_can_be_marked_reviewed(self):
        triage = StrongSignalTriage()
        result = triage.triage_signals(
            _hits(2),
            dispositions={"sig-0": "candidate_created", "sig-1": "dismissed"},
        )
        for rec in result["records"]:
            triage.mark_reviewed(rec, reviewed_by="SecurityLead")
        stats = triage.compute_stats(result["records"])
        self.assertEqual(stats["reviewed"], 2)

    def test_pending_record_manually_flagged_reviewed_is_not_counted(self):
        """State machine invariant: pending must never count as reviewed."""
        triage = StrongSignalTriage()
        record = triage.triage_signals(_hits(1))["records"][0]
        record["reviewed"] = True  # force the flag; disposition still pending
        stats = triage.compute_stats([record])
        self.assertEqual(stats["reviewed"], 0)

    def test_set_disposition_and_invalid_values(self):
        triage = StrongSignalTriage()
        record = triage.triage_signals(_hits(1))["records"][0]
        triage.set_disposition(record, "dismissed")
        self.assertEqual(record["disposition"], "dismissed")
        self.assertFalse(record["reviewed"])
        with self.assertRaises(InvalidInputError):
            triage.set_disposition(record, "auto_confirmed")
        with self.assertRaises(InvalidInputError):
            triage.triage_signals(_hits(1), dispositions={"sig-0": "maybe"})

    def test_module_level_wrapper(self):
        result = triage_strong_signals(_hits(4), max_records=3)
        self.assertEqual(len(result["records"]), 3)
        self.assertEqual(result["overflow"][0]["estimated_count"], 1)

    def test_process_s2_signals_sparse_and_retries(self):
        """SWR21-018: Triage.process_s2_signals drops cleared, <=1KB empty, skipped_ranges max 1 retry."""
        import json
        from auditkit.analysis.triage import Triage

        triage = Triage()
        empty = triage.process_s2_signals([], cleared=["a.py", "b.py"])
        self.assertNotIn("cleared", empty)
        self.assertLessEqual(len(json.dumps(empty)), 1024)

        out = triage.process_s2_signals(
            [],
            skipped_ranges=[{"path": "x.py", "line_start": 1, "line_end": 10}],
            unexamined_categories=["ssrf"],
            prior_skipped_retries={"x.py:1-10": 1},
        )
        self.assertNotIn("retry_specs", out)
        self.assertEqual({g["gap_kind"] for g in out["analysis_gaps"]}, {"skipped_range_exhausted", "unexamined_category"})

    def test_process_s2_signals_accepts_dict_unexamined_categories(self):
        """SDR21-027: dict-shaped unexamined categories are symmetric with string ones."""
        from auditkit.analysis.triage import Triage

        out = Triage().process_s2_signals(
            [],
            unexamined_categories=[{"category": "xxe", "reason": "parser config unreachable"}, "ssrf", {"reason": "no category"}],
        )
        gaps = {g["category"]: g for g in out["analysis_gaps"]}
        self.assertEqual(set(gaps), {"xxe", "ssrf"})
        self.assertIn("parser config unreachable", gaps["xxe"]["reason"])
        self.assertFalse(any(g["blocking_complete"] for g in gaps.values()))


if __name__ == "__main__":
    unittest.main()
