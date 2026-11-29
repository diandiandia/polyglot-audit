"""SWR21 <-> STR21 test-requirements traceability integrity checks.

Mechanically guarantees the binding defined in ``SWR_STR_TRACEABILITY_V2_1.md``:

- Proposition A (forward completeness): every SWR21-001..025 is covered by at
  least one STR; the SWR set parsed from the upstream document equals the set
  covered by the matrix.
- Proposition B (no orphan STR): every STR traces back to at least one defined
  SWR; no ghost SWR references.
- Proposition C (evidence reality): every evidence path cited by an STR exists
  on disk under ``tests/`` or ``tools/`` -- a test requirement may only point
  at runnable test assets, never at prose.

Machine-readable single source: ``docs/design/swr_str_traceability_v2_1.json``.
"""

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESIGN_DIR = REPO_ROOT / "docs" / "design"
SWR_DOC = DESIGN_DIR / "SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md"
TRACE_JSON = DESIGN_DIR / "swr_str_traceability_v2_1.json"


def _defined_swr_ids() -> set:
    text = SWR_DOC.read_text(encoding="utf-8")
    return set(
        m.group(1)
        for m in re.finditer(r"^\|\s*\*\*`(SWR21-\d{3})`\*\*", text, flags=re.M)
    )


class TestSwrStrTraceability(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SWR_DOC.is_file(), f"missing {SWR_DOC}")
        self.assertTrue(TRACE_JSON.is_file(), f"missing {TRACE_JSON}")
        self.data = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        self.strs = self.data["strs"]
        self.swr_defined = _defined_swr_ids()

    def test_upstream_document_defines_25_swr_items(self):
        self.assertEqual(len(self.swr_defined), 25, sorted(self.swr_defined))

    def test_str_ids_unique_and_continuous(self):
        ids = [s["str"] for s in self.strs]
        self.assertEqual(len(ids), len(set(ids)), "duplicate STR ids")
        expected = [f"STR21-{i:03d}" for i in range(1, len(ids) + 1)]
        self.assertEqual(ids, expected, "STR ids must be sequential from STR21-001")

    def test_proposition_a_forward_completeness(self):
        covered: set = set()
        for s in self.strs:
            self.assertTrue(s.get("source_swr"), f"{s['str']} has no source SWR")
            covered.update(s["source_swr"])
        self.assertEqual(
            covered, self.swr_defined,
            f"uncovered SWRs: {sorted(self.swr_defined - covered)}; "
            f"ghost SWRs: {sorted(covered - self.swr_defined)}",
        )

    def test_proposition_b_every_str_traces_to_defined_swr(self):
        for s in self.strs:
            for swr in s["source_swr"]:
                self.assertIn(swr, self.swr_defined, f"ghost {swr} in {s['str']}")

    def test_proposition_c_evidence_paths_exist(self):
        for s in self.strs:
            evidence = s.get("evidence") or []
            if s["status"] == "GAP":
                self.assertEqual(
                    evidence, [],
                    f"{s['str']} is GAP but cites evidence; promote to PARTIAL/EVIDENCED instead",
                )
                continue
            self.assertTrue(evidence, f"{s['str']} ({s['status']}) cites no test asset")
            for rel in evidence:
                p = REPO_ROOT / rel
                self.assertTrue(p.is_file(), f"{s['str']} cites missing asset: {rel}")
                self.assertTrue(
                    rel.startswith(("tests/", "tools/")),
                    f"{s['str']} evidence outside tests//tools/: {rel}",
                )

    def test_layers_and_status_vocabulary(self):
        valid_layers = set(self.data["rules"]["layers_valid"])
        valid_status = set(self.data["rules"]["status_values"])
        for s in self.strs:
            self.assertTrue(set(s["layers"]) <= valid_layers, f"{s['str']} bad layers")
            self.assertIn(s["status"], valid_status, f"{s['str']} bad status")
            if s["status"] in ("PARTIAL", "GAP"):
                self.assertTrue(
                    (s.get("gap_reason") or "").strip(),
                    f"{s['str']} is {s['status']} without gap_reason",
                )

    def test_full_chain_counts_consistent_with_sdr_swr_binding(self):
        # Cross-check with the SDR<->SWR binding baseline: same 25 SWRs, and the
        # five-layer structure (SDR21-039..043) is mirrored by STR L-tags.
        other = json.loads(
            (DESIGN_DIR / "requirements_traceability_v2_1.json").read_text(encoding="utf-8")
        )
        swr_there = set()
        for m in other["mappings"]:
            swr_there.update(m.get("primary_swr") or [])
            swr_there.update(m.get("supporting_swr") or [])
        self.assertEqual(swr_there, self.swr_defined)


if __name__ == "__main__":
    unittest.main()
