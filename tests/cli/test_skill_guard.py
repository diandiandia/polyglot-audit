"""STR21-033: SKILL.md machine-readable size guard (SD §1.4 一/3 机读强校验).

The coordination-layer entry file must stay <= 200 lines and <= 12 KB so the
model context never carries long-loop scheduling text. This test is the
anti-regression gate: previously the red line was only enforced by hand.
"""

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_MD = REPO_ROOT / "skill" / "SKILL.md"

MAX_LINES = 200
MAX_BYTES = 12 * 1024


class TestSkillMdSizeGuard(unittest.TestCase):
    def test_skill_md_within_line_and_byte_budget(self):
        self.assertTrue(SKILL_MD.is_file(), f"missing {SKILL_MD}")
        text = SKILL_MD.read_text(encoding="utf-8")
        line_count = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
        byte_count = len(text.encode("utf-8"))
        self.assertLessEqual(
            line_count, MAX_LINES,
            f"SKILL.md grew to {line_count} lines (limit {MAX_LINES}); "
            "coordination payload must stay lean (SD §1.4 一/3)",
        )
        self.assertLessEqual(
            byte_count, MAX_BYTES,
            f"SKILL.md grew to {byte_count} bytes (limit {MAX_BYTES})",
        )

    def test_skill_md_carries_no_long_loop_scheduling_text(self):
        """Zero long-loop coordination prose: dispatch/scheduling loops belong
        to the driver program, never to the model-facing entry file. Naming a
        mechanism (e.g. AIMD) in the command table is fine; instructing the
        model to loop/repeat is not."""
        text = SKILL_MD.read_text(encoding="utf-8").lower()
        for banned in ("while true", "repeat until", "keep looping", "step 1.", "step 2.", "step 3."):
            self.assertNotIn(banned, text, f"SKILL.md must not carry '{banned}'")


if __name__ == "__main__":
    unittest.main()
