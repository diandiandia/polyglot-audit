"""Requirements traceability integrity checks (REQUIREMENTS_TRACEABILITY_V2_1.md §4).

Mechanically guarantees the binding between the 57 system requirements
(``SDR21-001..057``) and the 28 software requirements (``SWR21-001..028``):

- Proposition A (forward completeness): every SDR has >= 1 primary SWR mapping.
- Proposition B (no orphan SWR): every SWR is referenced by >= 1 mapping.
- Proposition C (valid references, no ghosts): the ID sets parsed from the two
  upstream requirement documents equal the matrix ID sets exactly, and every
  matrix reference resolves to a defined ID.
- Proposition D (prose derivation, single-source discipline): the human-readable
  ``REQUIREMENTS_TRACEABILITY_V2_1.md`` §2/§3 tables and the §4 status summary
  must be exactly derivable from the JSON (prose may drift; JSON never lies).

Machine-readable single source: ``docs/design/requirements_traceability_v2_1.json``.
"""

import json
import re
import unittest
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESIGN_DIR = REPO_ROOT / "docs" / "design"
SDR_DOC = DESIGN_DIR / "SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md"
SWR_DOC = DESIGN_DIR / "SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md"
TRACE_DOC = DESIGN_DIR / "REQUIREMENTS_TRACEABILITY_V2_1.md"
TRACE_JSON = DESIGN_DIR / "requirements_traceability_v2_1.json"


def _defined_ids(doc: Path, prefix: str) -> set:
    """Requirement IDs from each document's item table (row anchors ``| **`PREFIX-nnn`** |``)."""
    text = doc.read_text(encoding="utf-8")
    return set(
        m.group(1)
        for m in re.finditer(r"^\|\s*\*\*`(" + prefix + r"-\d{3})`\*\*", text, flags=re.M)
    )


def _load_json() -> dict:
    return json.loads(TRACE_JSON.read_text(encoding="utf-8"))


def _ids(cell: str, prefix: str) -> set:
    return set(re.findall(prefix + r"-\d{3}", cell))


def _parse_forward_table(text: str) -> dict:
    """§2 rows: ``| SDR | 溯源 | 主拆解 | 支撑拆解 | ...`` → {sdr: (primary, supporting)}."""
    section = text.split("## 2. 正向拆解矩阵")[1].split("## 3.")[0]
    table: dict = {}
    for line in section.splitlines():
        m = re.match(r"\|\s*`(SDR21-\d{3})`\s*\|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        table[m.group(1)] = (_ids(cells[2], "SWR21"), _ids(cells[3], "SWR21"))
    return table


def _parse_reverse_table(text: str) -> dict:
    """§3 rows: ``| SWR | 模块 | 覆盖(主) | 覆盖(支撑) |`` → {swr: (primary, supporting)}."""
    section = text.split("## 3. 反向覆盖索引")[1].split("## 4.")[0]
    table: dict = {}
    for line in section.splitlines():
        m = re.match(r"\|\s*`(SWR21-\d{3})`\s*\|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        table[m.group(1)] = (_ids(cells[2], "SDR21"), _ids(cells[3], "SDR21"))
    return table


class TestRequirementsTraceability(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SDR_DOC.is_file(), f"missing {SDR_DOC}")
        self.assertTrue(SWR_DOC.is_file(), f"missing {SWR_DOC}")
        self.assertTrue(TRACE_JSON.is_file(), f"missing {TRACE_JSON}")
        self.data = _load_json()
        self.sdr_defined = _defined_ids(SDR_DOC, "SDR21")
        self.swr_defined = _defined_ids(SWR_DOC, "SWR21")
        self.mappings = self.data["mappings"]

    def test_upstream_documents_define_the_full_id_ranges(self):
        self.assertEqual(
            len(self.sdr_defined), 57,
            f"SDR doc defines {len(self.sdr_defined)} items: {sorted(self.sdr_defined)}",
        )
        self.assertEqual(
            len(self.swr_defined), 28,
            f"SWR doc defines {len(self.swr_defined)} items: {sorted(self.swr_defined)}",
        )

    def test_proposition_a_forward_completeness(self):
        mapped_sdrs = {m["sdr"] for m in self.mappings}
        self.assertEqual(mapped_sdrs, self.sdr_defined, "matrix SDR set != document SDR set")
        for m in self.mappings:
            self.assertTrue(
                m.get("primary_swr"),
                f"{m['sdr']} has no primary SWR decomposition",
            )

    def test_proposition_b_reverse_no_orphans(self):
        referenced: set = set()
        for m in self.mappings:
            referenced.update(m.get("primary_swr") or [])
            referenced.update(m.get("supporting_swr") or [])
        self.assertEqual(
            referenced, self.swr_defined,
            f"orphan SWRs (defined but unreferenced): {sorted(self.swr_defined - referenced)}; "
            f"ghost SWRs (referenced but undefined): {sorted(referenced - self.swr_defined)}",
        )

    def test_proposition_c_all_references_resolve(self):
        for m in self.mappings:
            self.assertIn(m["sdr"], self.sdr_defined, f"ghost SDR {m['sdr']}")
            for swr in (m.get("primary_swr") or []) + (m.get("supporting_swr") or []):
                self.assertIn(swr, self.swr_defined, f"ghost SWR {swr} in {m['sdr']}")

    def test_layers_and_status_vocabulary(self):
        valid_layers = set(self.data["rules"]["layers_valid"])
        valid_status = set(self.data["rules"]["status_values"])
        for m in self.mappings:
            self.assertTrue(
                set(m.get("layers") or []) <= valid_layers,
                f"{m['sdr']} carries invalid layer tags: {m.get('layers')}",
            )
            self.assertTrue(m.get("layers"), f"{m['sdr']} missing verification layers")
            self.assertIn(m["status"], valid_status, f"{m['sdr']} invalid status {m['status']}")
            if m["status"] == "PARTIAL":
                self.assertTrue(
                    (m.get("residual_gap") or "").strip(),
                    f"{m['sdr']} is PARTIAL without residual_gap",
                )

    def test_modules_and_count_budgets_consistent(self):
        # The mapping count must match the ranges both documents lock in.
        self.assertEqual(len(self.mappings), 57)
        # Registry-level budgets echo the same numbers (single source of counts).
        reg = json.loads(
            (REPO_ROOT / "skill" / "registry" / "schemas.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(reg["schemas"]), 8)

    # ---- Proposition D: prose derivation (md must equal the JSON it claims to mirror) ----

    def test_trace_doc_forward_table_derives_from_json(self):
        text = TRACE_DOC.read_text(encoding="utf-8")
        parsed = _parse_forward_table(text)
        self.assertEqual(
            set(parsed), {m["sdr"] for m in self.mappings},
            "§2 forward table rows != JSON mapping keys",
        )
        for m in self.mappings:
            prim, supp = parsed[m["sdr"]]
            self.assertEqual(
                prim, set(m["primary_swr"]),
                f"§2 {m['sdr']} primary column drifted from JSON",
            )
            self.assertEqual(
                supp, set(m["supporting_swr"]),
                f"§2 {m['sdr']} supporting column drifted from JSON",
            )

    def test_trace_doc_reverse_table_derives_from_json(self):
        text = TRACE_DOC.read_text(encoding="utf-8")
        parsed = _parse_reverse_table(text)
        json_prim: dict = {}
        json_supp: dict = {}
        for m in self.mappings:
            for w in m["primary_swr"]:
                json_prim.setdefault(w, set()).add(m["sdr"])
            for w in m["supporting_swr"]:
                json_supp.setdefault(w, set()).add(m["sdr"])
        self.assertEqual(
            set(parsed), set(json_prim) | set(json_supp),
            "§3 reverse table rows != SWRs referenced by JSON",
        )
        for wid, (prim, supp) in parsed.items():
            self.assertEqual(
                prim, json_prim.get(wid, set()),
                f"§3 {wid} primary column drifted from JSON",
            )
            self.assertEqual(
                supp, json_supp.get(wid, set()),
                f"§3 {wid} supporting column drifted from JSON",
            )

    def test_trace_doc_status_summary_derives_from_json(self):
        text = TRACE_DOC.read_text(encoding="utf-8")
        m = re.search(
            r"`IMPLEMENTED` (\d+) 条、`PARTIAL` (\d+) 条、`PENDING` (\d+) 条", text
        )
        self.assertIsNotNone(m, "§4 status summary sentence not found in trace doc")
        counts = Counter(mm["status"] for mm in self.mappings)
        self.assertEqual(
            (int(m.group(1)), int(m.group(2)), int(m.group(3))),
            (counts["IMPLEMENTED"], counts["PARTIAL"], counts["PENDING"]),
            "§4 status summary drifted from JSON status counts",
        )


class TestCrossDocCountConsistency(unittest.TestCase):
    """2026-12-11 external review: stale prose counts survived because no
    guard compared the DOC-side counters against the machine baselines."""

    def test_binding_rule_counts_match_json_matrix_size(self):
        json_map = json.loads(TRACE_JSON.read_text(encoding="utf-8"))["mappings"]
        sdr_ids = {m["sdr"] for m in json_map}
        swr_ids = {s for m in json_map for s in m["primary_swr"]}
        swr_ids |= {s for m in json_map for s in m.get("supporting_swr") or []}
        text = TRACE_DOC.read_text(encoding="utf-8")
        m1 = re.search(r"`SDR21-001`～`SDR21-(\d+)` 共 (\d+) 条系统需求", text)
        m2 = re.search(r"`SWR21-001`～`SWR21-(\d+)` 共 (\d+) 条软件需求", text)
        self.assertIsNotNone(m1, "TRACE doc rule 1 must state the SDR range and count")
        self.assertIsNotNone(m2, "TRACE doc rule 2 must state the SWR range and count")
        self.assertEqual(int(m1.group(2)), len(sdr_ids))
        self.assertEqual(int(m1.group(1)), max(int(s.split("-")[1]) for s in sdr_ids))
        self.assertEqual(int(m2.group(2)), len(swr_ids))
        self.assertEqual(int(m2.group(1)), max(int(s.split("-")[1]) for s in swr_ids))

    def test_json_rules_text_counts_match_matrix_size(self):
        raw = TRACE_JSON.read_text(encoding="utf-8")
        json_map = json.loads(raw)["mappings"]
        n_sdr = len({m["sdr"] for m in json_map})
        m = re.search(r"every SDR21-xxx \((\d+) items\)", raw)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), n_sdr)

    def test_no_stale_fsm_edge_counts_in_design_docs(self):
        """The registry events.json transition list is the single source; the
        old 22-edge prose predated the incomplete -> active edge."""
        registry = json.loads(
            (REPO_ROOT / "skill" / "registry" / "events.json").read_text(encoding="utf-8")
        )
        n_edges = len(registry["state_transitions"])
        self.assertEqual(n_edges, 24, "registry FSM edge count changed; update this guard")
        for md in DESIGN_DIR.glob("*.md"):
            text = md.read_text(encoding="utf-8")
            self.assertNotIn("22 边", text, f"{md.name} still carries the stale 22-edge count")
            self.assertNotIn("16 事件/22", text, f"{md.name} still carries the stale event/edge pair")


class TestSelfReviewVocabularySync(unittest.TestCase):
    """knowledge/ is a DAG leaf and must keep its anomaly-category set as a
    literal; this guard pins the literal to the single source in
    contracts.types so the two can never drift."""

    def test_admission_categories_match_contracts_source(self):
        import sys as _sys

        if str(REPO_ROOT / "skill" / "scripts") not in _sys.path:
            _sys.path.insert(0, str(REPO_ROOT / "skill" / "scripts"))
        from auditkit.contracts.types import SELF_REVIEW_ANOMALY_CATEGORIES as SOURCE
        from auditkit.knowledge.admission import CardAdmissionChecker

        self.assertEqual(
            frozenset(CardAdmissionChecker.SELF_REVIEW_ANOMALY_CATEGORIES),
            frozenset(SOURCE),
        )


if __name__ == "__main__":


    unittest.main()
