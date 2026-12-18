"""Controlled import tests for portable skill-review data (DSR-071 / SWR-016 / SR-028).

The import gate is default-deny: a portable payload enters skill knowledge
only with (a) exact export-whitelist structure, (b) no free text / paths /
target identifiers, and (c) upgrade evidence (two independent runs or a
recorded blocking exception).
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/DETAILED_DEVELOPMENT_REQUIREMENTS.md DSR-071
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md §8 (SD-11), SYSTEM_REQUIREMENTS.md SR-016/SR-028
# SWR-016  导出只允许有限的无自由文本字段，经审核后才可用于升级；失败关闭
# SWR-028  同类问题来自至少两次独立运行或属于阻断性缺陷，例外须记录
# ==============================================================================

from __future__ import annotations

import unittest

from auditkit.knowledge.admission import CardAdmissionChecker, KnowledgeInputError


def _valid_payload() -> dict:
    return {
        "schema_version": "2.1",
        "export_kind": "portable_review",
        "run_id_digest": "a" * 64,
        "skill_version": "2.1.0",
        "knowledge_version": "2.1.0",
        "report_generation_id": 1,
        "revision": 0,
        "salvaged_from_corrupt": False,
        "export_locked": True,
        "languages": [
            {
                "language": "zh",
                "fidelity": "ast_exact",
                "unit_count": 12,
                "candidate_count": 1,
                "confirmed_count": 1,
            }
        ],
        "metrics": {"token_ratio": {"value": None}},
        "findings_summary": {"confirmed": 1, "needs_validation": 0},
        "injection_alerts": [],
    }


class TestControlledImport(unittest.TestCase):

    def setUp(self):
        self.checker = CardAdmissionChecker()

    # --- happy path -------------------------------------------------------
    def test_valid_payload_with_two_independent_runs_is_admitted(self):
        result = self.checker.admit_portable_review(
            _valid_payload(), independent_run_ids=["run-a", "run-b"]
        )
        self.assertTrue(result["admitted"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["admission_record"]["decision"], "admitted")

    def test_blocking_exception_with_rationale_is_admitted(self):
        result = self.checker.admit_portable_review(
            _valid_payload(),
            independent_run_ids=["run-a"],
            is_blocking_exception=True,
            blocking_rationale="privacy incident requires immediate review",
        )
        self.assertTrue(result["admitted"])
        self.assertTrue(result["admission_record"]["is_blocking_exception"])

    # --- evidence gate (default deny) -------------------------------------
    def test_single_run_without_exception_is_rejected(self):
        result = self.checker.admit_portable_review(
            _valid_payload(), independent_run_ids=["run-a"]
        )
        self.assertFalse(result["admitted"])
        self.assertTrue(any("2 independent runs" in r for r in result["reasons"]))

    def test_blocking_exception_without_rationale_is_rejected(self):
        result = self.checker.admit_portable_review(
            _valid_payload(),
            independent_run_ids=["run-a"],
            is_blocking_exception=True,
            blocking_rationale="",
        )
        self.assertFalse(result["admitted"])

    def test_no_evidence_at_all_is_rejected(self):
        result = self.checker.admit_portable_review(
            _valid_payload(), independent_run_ids=[]
        )
        self.assertFalse(result["admitted"])

    # --- structural whitelist (raises, mirroring export side) --------------
    def test_non_whitelisted_root_key_raises(self):
        payload = _valid_payload()
        payload["project_name"] = "acme-portal"
        with self.assertRaises(KnowledgeInputError):
            self.checker.admit_portable_review(payload, ["run-a", "run-b"])

    def test_non_whitelisted_language_stat_key_raises(self):
        payload = _valid_payload()
        payload["languages"] = [{"language": "zh", "fidelity": "ast_exact",
                                  "unit_count": 1, "candidate_count": 0, "confirmed_count": 0,
                                  "repo_url": "https://example.invalid/acme"}]
        with self.assertRaises(KnowledgeInputError):
            self.checker.admit_portable_review(payload, ["run-a", "run-b"])

    def test_non_integer_findings_summary_value_raises(self):
        payload = _valid_payload()
        payload["findings_summary"] = {"confirmed": {"nested": 1}}
        with self.assertRaises(KnowledgeInputError):
            self.checker.admit_portable_review(payload, ["run-a", "run-b"])

    def test_invalid_fidelity_outside_enum_raises(self):
        payload = _valid_payload()
        payload["languages"] = [{"language": "zh", "fidelity": "unknown_fidelity",
                                  "unit_count": 1, "candidate_count": 0, "confirmed_count": 0}]
        with self.assertRaises(KnowledgeInputError):
            self.checker.admit_portable_review(payload, ["run-a", "run-b"])

    # --- free-text / path / identifier guard -------------------------------
    def test_long_free_text_in_scalar_is_policy_rejected(self):
        payload = _valid_payload()
        payload["skill_version"] = (
            "this skill version string is far too long and carries free text descriptions"
        )
        result = self.checker.admit_portable_review(payload, ["run-a", "run-b"])
        self.assertFalse(result["admitted"])
        self.assertTrue(any("exceeds 64 chars" in r for r in result["reasons"]))

    def test_path_like_string_is_policy_rejected(self):
        payload = _valid_payload()
        payload["skill_version"] = "../targets/acme/report"
        result = self.checker.admit_portable_review(payload, ["run-a", "run-b"])
        self.assertFalse(result["admitted"])
        self.assertTrue(any("path-like" in r for r in result["reasons"]))

    # --- record integrity --------------------------------------------------
    def test_admission_record_is_stable_and_digest_bound(self):
        payload = _valid_payload()
        r1 = self.checker.admit_portable_review(payload, ["run-a", "run-b"])
        r2 = self.checker.admit_portable_review(payload, ["run-a", "run-b"])
        self.assertEqual(r1["payload_digest"], r2["payload_digest"])
        self.assertEqual(r1["admission_record"]["payload_digest"], r1["payload_digest"])
        self.assertEqual(r1["admission_record"]["independent_run_ids"], ["run-a", "run-b"])

    def test_digest_is_key_order_independent(self):
        """SWR-016/028: semantically identical payloads produce identical
        admission records regardless of key insertion order (canonical JSON)."""
        p1 = _valid_payload()
        # Reversed key order for same content
        p2 = {
            "injection_alerts": [],
            "findings_summary": {"confirmed": 1, "needs_validation": 0},
            "metrics": {"token_ratio": {"value": None}},
            "languages": [
                {
                    "confirmed_count": 1,
                    "candidate_count": 1,
                    "unit_count": 12,
                    "fidelity": "ast_exact",
                    "language": "zh",
                }
            ],
            "export_locked": True,
            "salvaged_from_corrupt": False,
            "revision": 0,
            "report_generation_id": 1,
            "knowledge_version": "2.1.0",
            "skill_version": "2.1.0",
            "run_id_digest": "a" * 64,
            "export_kind": "portable_review",
            "schema_version": "2.1",
        }
        r1 = self.checker.admit_portable_review(p1, ["run-a", "run-b"])
        r2 = self.checker.admit_portable_review(p2, ["run-a", "run-b"])
        self.assertTrue(r1["admitted"])
        self.assertTrue(r2["admitted"])
        self.assertEqual(r1["payload_digest"], r2["payload_digest"])


if __name__ == "__main__":
    unittest.main()
