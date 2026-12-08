"""Packet budget precedence + hunt fan-out estimate (`RUN-LESSONS sf-002`).

The historical failure: the effective per-packet cap was a hidden 16000
PacketBuilder default; `packet_continuation_budget_chars` was accepted by the
config schema but never raised the cap, so large units fanned out dozens of
continuations and hit the per-unit cap leaving coverage holes (a real-target
run needed a full remediation re-run). These tests pin the explicit precedence:
packet_max_chars > context_window_tokens formula > 16000 default.
"""

import unittest

from auditkit.app.service import AuditService

eff = AuditService._effective_packet_max_chars
est = AuditService._estimate_range_chars


class TestEffectivePacketMaxChars(unittest.TestCase):
    def test_default_without_config_is_16000(self):
        self.assertEqual(eff({}), 16000)
        self.assertEqual(eff(None), 16000)

    def test_packet_max_chars_takes_highest_precedence(self):
        # Even alongside a context_window_tokens that would derive a different value.
        self.assertEqual(eff({"packet_max_chars": 88000, "context_window_tokens": 200000}), 88000)
        self.assertEqual(eff({"packet_max_chars": 200000}), 200000)
        # Floor honored.
        self.assertEqual(eff({"packet_max_chars": 16000}), 16000)

    def test_packet_max_chars_below_floor_is_ignored(self):
        self.assertEqual(eff({"packet_max_chars": 1000}), 16000)
        self.assertEqual(eff({"packet_max_chars": True}), 16000)  # bool is not an int knob
        self.assertEqual(eff({"packet_max_chars": "88000"}), 16000)  # string rejected

    def test_context_window_tokens_formula(self):
        # min(50000, 200000*0.2)=40000 code tokens; (FIXED+40000)*4 must exceed 16000.
        got = eff({"context_window_tokens": 200000})
        self.assertGreater(got, 16000)
        # Small window: (4000 + 20)*4 — formula never dips below the 16000 floor.
        self.assertEqual(eff({"context_window_tokens": 100}), 16080)
        # The code-token share is clamped at 50000.
        self.assertEqual(
            eff({"context_window_tokens": 10_000_000}),
            eff({"context_window_tokens": 250000}),
        )

    def test_builder_for_run_reads_packet_max_chars(self):
        import json, tempfile
        from pathlib import Path
        from auditkit.analysis.packets import PacketBuilder

        svc = AuditService.__new__(AuditService)  # skip __init__(skill_dir, ...)
        with tempfile.TemporaryDirectory() as td:
            run = Path(td)
            (run / "config.json").write_text(json.dumps({"packet_max_chars": 64000}))
            self.assertEqual(svc._packet_builder_for_run(run).max_chars, 64000)
            # No config -> hard default builder.
            (run / "config.json").unlink()
            self.assertEqual(svc._packet_builder_for_run(run).max_chars, 16000)


class TestEstimateRangeChars(unittest.TestCase):
    WIDTHS = {"big.php": (16000, 1000), "small.rb": (0, 0)}

    def test_known_file_widths_drive_per_line_estimate(self):
        # 16000 bytes / 1000 lines = 16 + 8 = 24 chars/line; 500 lines -> 12000.
        ranges = [{"path": "big.php", "line_start": 1, "line_end": 500}]
        self.assertEqual(est(ranges, self.WIDTHS), 500 * 24)

    def test_unknown_file_falls_back_to_default_per_line(self):
        ranges = [{"path": "unknown.php", "line_start": 1, "line_end": 10}]
        self.assertEqual(est(ranges, self.WIDTHS), 10 * 88)

    def test_tolerates_malformed_ranges(self):
        # {} contributes one default-width line (line_start defaults to line_end).
        self.assertEqual(est([None, {}, "x"], self.WIDTHS), 88)
        self.assertEqual(est(None, self.WIDTHS), 0)


if __name__ == "__main__":
    unittest.main()
