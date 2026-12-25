"""SWR21 <-> STR21 test-requirements traceability integrity checks.

Mechanically guarantees the binding defined in ``SWR_STR_TRACEABILITY_V2_1.md``:

- Proposition A (forward completeness): every SWR21-001..029 is covered by at
  least one STR; the SWR set parsed from the upstream document equals the set
  covered by the matrix.
- Proposition B (no orphan STR): every STR traces back to at least one defined
  SWR; no ghost SWR references.
- Proposition C (evidence reality): every evidence path cited by an STR exists
  on disk under ``tests/`` or ``tools/`` -- a test requirement may only point
  at runnable test assets, never at prose.
- Proposition D (doc == JSON): the human-readable tables (§2 rows, §3 forward
  matrix) and the §4 status counts in ``SWR_STR_TRACEABILITY_V2_1.md`` agree
  with the JSON, so the prose view cannot drift from the authoritative data.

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
STR_DOC = DESIGN_DIR / "SWR_STR_TRACEABILITY_V2_1.md"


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

    def test_upstream_document_defines_29_swr_items(self):
        self.assertEqual(len(self.swr_defined), 29, sorted(self.swr_defined))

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

    def test_proposition_d_document_tables_match_json(self):
        text = STR_DOC.read_text(encoding="utf-8")
        by_id = {s["str"]: s for s in self.strs}

        listing = text.split("## 2. ")[1].split("## 3. ")[0]
        rows = {}
        for line in listing.splitlines():
            m = re.match(r"\|[^|]*\|\s*`(STR21-\d{3})`\s*\|", line)
            if m:
                rows[m.group(1)] = [c.strip() for c in line.strip().strip("|").split("|")]
        self.assertEqual(sorted(rows), sorted(by_id), "§2 rows != JSON strs")
        for sid, cells in rows.items():
            entry = by_id[sid]
            with self.subTest(str=sid):
                self.assertEqual(re.findall(r"SWR21-\d{3}", cells[2]), entry["source_swr"])
                self.assertEqual(re.findall(r"L[1-5]", cells[3]), entry["layers"])
                self.assertEqual(cells[6], entry["status"])
                stems = {Path(e).stem for e in entry["evidence"]}
                cited = [re.sub(r"\(.*?\)", "", t).strip() for t in cells[5].split(",") if t.strip()]
                # Exact-set equality (2026-12-11 external review): the old
                # subset check silently tolerated an MD row that cited FEWER
                # evidence files than the JSON carries, masking drift between
                # the human table and the machine baseline.
                self.assertTrue(cited, f"§2 evidence empty for {sid}")
                self.assertEqual(
                    sorted(set(cited)), sorted(stems),
                    f"§2 evidence {sorted(set(cited))} vs JSON {sorted(stems)} for {sid}",
                )
                # Guard against semantic polarity drift between JSON clause and MD summary (e.g. STR21-037/STR21-129 D3b).
                def _claims_strong_blocking(txt: str) -> bool:
                    if "阻断 complete" in txt and "非阻断" not in txt and "不再阻断" not in txt:
                        return True
                    return (
                        "强信号" in txt
                        and "阻断" in txt
                        and "披露残差" not in txt
                        and "非阻断" not in txt
                        and "唯一可行动阻断" not in txt
                    )

                j_clause = entry.get("clause") or ""
                md_summary = cells[4]
                if _claims_strong_blocking(j_clause) and ("披露残差" in md_summary or "非阻断" in md_summary):
                    self.fail(f"{sid} JSON clause claims blocking while MD summary claims residual disclosure")
                if ("披露残差" in j_clause or "非阻断" in j_clause) and _claims_strong_blocking(md_summary):
                    self.fail(f"{sid} JSON clause claims residual disclosure while MD summary claims blocking")

        forward: dict = {}
        for s in self.strs:
            for swr in s["source_swr"]:
                forward.setdefault(swr, set()).add(s["str"])
        matrix = text.split("## 3. ")[1].split("## 4. ")[0]
        seen = set()
        for line in matrix.splitlines():
            m = re.match(r"\|\s*`(SWR21-\d{3})`\s*\|(.*)\|", line)
            if not m:
                continue
            cell = m.group(2)
            ids = set(re.findall(r"STR21-\d{3}", cell))
            for lo, hi in re.findall(r"STR21-(\d{3})`～`STR21-(\d{3})", cell):
                ids |= {f"STR21-{i:03d}" for i in range(int(lo), int(hi) + 1)}
            seen.add(m.group(1))
            self.assertEqual(ids, forward.get(m.group(1), set()), f"§3 row {m.group(1)}")
        self.assertEqual(seen, self.swr_defined)

        counts = re.search(
            r"\*\*(\d+)/(\d+) 条 STR.*?`EVIDENCED` (\d+) 条、`PARTIAL` (\d+) 条、`GAP` (\d+) 条", text
        )
        self.assertIsNotNone(counts, "§4 status sentence not found")
        statuses = [s["status"] for s in self.strs]
        self.assertEqual(
            tuple(int(g) for g in counts.groups()),
            (len(self.strs), len(self.strs), statuses.count("EVIDENCED"),
             statuses.count("PARTIAL"), statuses.count("GAP")),
        )
        chain_m = re.search(r"STR21-xxx`?（软件测试需求，(\d+)\s*条", text)
        self.assertIsNotNone(chain_m, "header chain STR count not found")
        self.assertEqual(int(chain_m.group(1)), len(self.strs))

    def test_full_chain_counts_consistent_with_sdr_swr_binding(self):
        # Cross-check with the SDR<->SWR binding baseline: same 29 SWRs, and the
        # five-layer structure (SDR21-039..043) is mirrored by STR L-tags.
        other = json.loads(
            (DESIGN_DIR / "requirements_traceability_v2_1.json").read_text(encoding="utf-8")
        )
        swr_there = set()
        for m in other["mappings"]:
            swr_there.update(m.get("primary_swr") or [])
            swr_there.update(m.get("supporting_swr") or [])
        self.assertEqual(swr_there, self.swr_defined)

    def test_every_sdr_declared_layer_reachable_via_swr_strs(self):
        other = json.loads(
            (DESIGN_DIR / "requirements_traceability_v2_1.json").read_text(encoding="utf-8")
        )
        swr_to_layers: dict = {}
        for s in self.strs:
            for swr in s["source_swr"]:
                swr_to_layers.setdefault(swr, set()).update(s.get("layers") or [])
        gaps = []
        for m in other["mappings"]:
            swr_ids = (m.get("primary_swr") or []) + (m.get("supporting_swr") or [])
            covered = set()
            for swr in swr_ids:
                covered |= swr_to_layers.get(swr, set())
            missing = sorted(set(m.get("layers") or []) - covered)
            if missing:
                gaps.append(f"{m['sdr']}: missing {missing} (covered {sorted(covered)})")
        self.assertEqual(gaps, [], "SDR verification layers not connected via SWR->STR:\n  " + "\n  ".join(gaps))


if __name__ == "__main__":
    unittest.main()
