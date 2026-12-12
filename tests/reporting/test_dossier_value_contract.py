"""B4 (2026-12-12 review): dossier export value contract.

The structural schema previously accepted coverage 1.4, citation counts of -1,
and nullable metrics with no reason — structurally-valid, semantically
meaningless exports. Pinned here: value ranges, mandatory reason, producers
that always carry the reason, and the attempt-denominator disclosure.
"""

import json
import unittest

from auditkit.contracts.schema_validator import SchemaValidator, load_schema
from auditkit.reporting.cost import CostTracker


def _portable(**coverage):
    doc = {
        "schema_version": "2.1",
        "export_kind": "portable_review",
        "run_id_digest": "a" * 64,
        "skill_version": "2.1.0",
        "knowledge_version": "2.1-abcdef",
        "report_generation_id": 1,
        "revision": 1,
        "salvaged_from_corrupt": False,
        "export_locked": True,
        "languages": [],
        "metrics": {},
        "findings_summary": {"confirmed": 0, "needs_validation": 0, "rejected": 0, "unverified": 0},
        "coverage": coverage,
        "injection_alerts": [],
    }
    return doc


class TestDossierExportValueContract(unittest.TestCase):

    def setUp(self):
        self.v = SchemaValidator(load_schema("dossier_export"))

    def test_review_counterexamples_rejected(self):
        self.assertTrue(self.v.validate(_portable(context_coverage_ratio=1.4)))
        self.assertTrue(self.v.validate(_portable(cards_cited_distinct=-1)))
        self.assertEqual(self.v.validate(_portable(context_coverage_ratio=1.0)), [])
        self.assertEqual(self.v.validate(_portable(cards_cited_distinct=0)), [])

    def test_nullable_metric_requires_reason(self):
        doc = _portable()
        doc["metrics"]["m"] = {"value": None}
        self.assertTrue(self.v.validate(doc))
        # 2026-12-12 review: value AND reason both null is an unfalsifiable
        # metric — the explicit missing-value rule rejects it (the B4 batch
        # pinned the old permissive rule; this supersedes it).
        doc["metrics"]["m"] = {"value": None, "reason": None}
        self.assertTrue(self.v.validate(doc))
        doc["metrics"]["m"] = {"value": None, "reason": "usage missing"}
        self.assertEqual(self.v.validate(doc), [])

    def test_legacy_bare_number_metric_remains_compatible(self):
        """The explicit compatibility rule (2026-12-12 review): a bare NUMBER
        is the legacy same-majority form — accepted, readers treat it as a
        value without a reason contract."""
        doc = _portable()
        doc["metrics"]["legacy_total"] = 120
        self.assertEqual(self.v.validate(doc), [])
        doc["metrics"]["legacy_negative"] = -1
        self.assertTrue(self.v.validate(doc))
        # Known-zero with an explicit null reason stays legal — but on a
        # FRESH doc: the -1 above already invalidates it, and the assertion
        # below must test the zero-reason rule alone.
        doc_zero = _portable()
        doc_zero["metrics"]["m"] = {"value": 0, "reason": None}
        self.assertEqual(self.v.validate(doc_zero), [])

    def test_normalize_portable_metrics_always_carries_reason(self):
        from auditkit.reporting.generator import ReportGenerator

        norm = ReportGenerator._normalize_portable_metrics(
            {"computed": {"value": 1.0, "reason": None},
             "unknown": {"value": None, "reason": "no data"},
             "falsy_missing": {"value": 0}},
            {},
        )
        for name, entry in norm.items():
            self.assertIn("reason", entry, f"metric {name} lost its reason slot")
        self.assertIsNone(norm["computed"]["reason"])
        self.assertEqual(norm["unknown"]["reason"], "no data")
        self.assertIsNone(norm["falsy_missing"]["reason"])

    def test_usage_ratio_discloses_attempt_denominator(self):
        t = CostTracker()
        t.set_usage_coverage(1, 2)
        entry = t._six_ten_metrics({})["usage_task_coverage_ratio"]
        self.assertEqual(entry["value"], 0.5)
        self.assertIn("attempts", str(entry["reason"]))
        none_t = CostTracker()
        entry_none = none_t._six_ten_metrics({})["usage_task_coverage_ratio"]
        self.assertIsNone(entry_none["value"])


if __name__ == "__main__":
    unittest.main()
