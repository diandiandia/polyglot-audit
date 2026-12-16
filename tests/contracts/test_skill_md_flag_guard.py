"""Guards against stale traceability counts and SKILL.md flag drift.

2026-12-15 fifth external review: the count sentences in the traceability
docs drifted twice (57→58 SDR, 28→29 SWR) because the guards only checked
§1 rules — this suite scans the WHOLE documents for the retired numbers,
and pins the SKILL.md CLI table to the key recovery/repair flags so the
in-session coordinator cannot miss them again.
"""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REQ_MD = REPO / "docs" / "design" / "REQUIREMENTS_TRACEABILITY_V2_1.md"
STR_MD = REPO / "docs" / "design" / "SWR_STR_TRACEABILITY_V2_1.md"
STR_JSON = REPO / "docs" / "design" / "swr_str_traceability_v2_1.json"
SKILL_MD = REPO / "skill" / "SKILL.md"

# Retired count wordings — none may reappear anywhere in either doc.
STALE_PATTERNS = [
    "57 条全覆盖",
    "28 条无孤儿",
    "{SDR21-001..057}",
    "{SWR21-001..028}",
    "共 57 条",
    "共 28 条",
    "28 条全覆盖",
    "`028` 共",
    "25 SWRs",
    "(28 items)",
    "(57 items)",
]

REQUIRED_COUNTS = {
    REQ_MD: ["58 条全覆盖", "29 条无孤儿"],
    STR_MD: ["共 29 条软件需求", "29 条全覆盖"],
}


class TestTraceabilityCountsNoStaleNumbers(unittest.TestCase):

    def test_no_retired_count_wordings_anywhere(self):
        for path in (REQ_MD, STR_MD):
            text = path.read_text(encoding="utf-8")
            for pat in STALE_PATTERNS:
                self.assertNotIn(pat, text, f"{path.name} still carries stale count: {pat}")

    def test_json_rules_carry_current_counts(self):
        import json

        rules = json.loads(STR_JSON.read_text(encoding="utf-8"))["rules"]
        blob = json.dumps(rules, ensure_ascii=False)
        self.assertNotIn("(28 items)", blob)
        self.assertIn("(29 items)", blob)
        # SDR/SWR counts live in the requirements-traceability JSON rules.
        req_rules = json.loads(
            (REPO / "docs" / "design" / "requirements_traceability_v2_1.json")
            .read_text(encoding="utf-8")
        )["rules"]
        req_blob = json.dumps(req_rules, ensure_ascii=False)
        self.assertNotIn("(57 items)", req_blob)
        self.assertIn("(58 items)", req_blob)
        self.assertNotIn("(28 items)", req_blob)
        self.assertIn("(29 items)", req_blob)

    def test_required_current_counts_present(self):
        for path, needles in REQUIRED_COUNTS.items():
            text = path.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{path.name} missing current count: {needle}")


class TestSkillMdCliFlagGuard(unittest.TestCase):
    """SWR21-017 / STR21-145: the SKILL.md CLI table must surface every core
    subcommand and the key recovery/repair flags (the in-session coordinator
    reads SKILL.md alone — a missing flag there is an unreachable mechanism)."""

    def test_core_subcommands_listed(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        for cmd in ("guide", "doctor", "prepare", "run", "next", "submit",
                    "status", "pause", "resume", "finalize", "report", "mcp"):
            self.assertTrue(
                re.search(rf"\|\s*`{cmd}`\s*\|", text),
                f"SKILL.md CLI table missing subcommand: {cmd}",
            )

    def test_key_recovery_flags_listed(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        required_in_row = {
            "resume": ["--salvage", "--top-up", "--cede-verify", "--patch-holes"],
            "run": ["--concurrency auto", "--task-timeout"],
            "finalize": ["--adjudicate"],
            "report": ["--merge-runs", "--export", "--out-dir"],
            "prepare": ["--snapshot-from", "--enable-s4"],
            "pause": ["--reclaim"],
            "submit": ["--dry-run"],
        }
        for cmd, flags in required_in_row.items():
            m = re.search(rf"\|\s*`{cmd}`\s*\|(.*?)\|\s*\n", text, re.S)
            self.assertIsNotNone(m, f"SKILL.md CLI table row not found for: {cmd}")
            row = m.group(1)
            for flag in flags:
                # Flags render with argument placeholders inside the same
                # backtick span ("`--top-up <bucket>=<N>`") — match the flag
                # token, not the whole span.
                self.assertIn(flag, row, f"SKILL.md `{cmd}` row missing flag: {flag}")

    def test_incomplete_consumption_path_documented(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertIn("`patch:`", text, "patch: task-key consumption path must be described")
        self.assertIn("bare `resume`", text)


if __name__ == "__main__":
    unittest.main()
