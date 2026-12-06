"""cards_cited is validator-enforced with closed-set membership (live-run lesson).

Three consecutive runs recorded zero knowledge-card citations across two
instruction generations: instructed-but-optional envelope fields are
systematically ignored by workers, so the requirement lives in the semantic
validator. "other:<tag>" stays available so the rule is honestly satisfiable
even when no card applies; membership against the active catalog makes
fabrication mechanically detectable (unlike anchor symbols, card ids are a
closed set).
"""

import unittest

from auditkit.contracts.semantic_validator import semantic_check


def _result(kind="hunt", cards=None, omit=False):
    r = {
        "schema_version": "2.1",
        "task_id": "t-1",
        "attempt_id": "att-1",
        "kind": kind,
        "coverage": [],
        "records": [],
        "overflow": [],
    }
    if not omit:
        r["cards_cited"] = cards if cards is not None else ["cpp-01"]
    return r


class TestCardsCitedEnforcement(unittest.TestCase):

    def _violations(self, result, allowed=frozenset({"cpp-01", "cpp-02"})):
        return semantic_check("worker_result", result, {
            "expected_kind": result.get("kind"),
            "allowed_card_ids": allowed,
        })

    def _rules(self, result, allowed=frozenset({"cpp-01", "cpp-02"})):
        return {v.rule_id for v in self._violations(result, allowed)}

    def test_missing_cards_cited_rejected(self):
        rules = self._rules(_result(omit=True))
        self.assertIn("cards_cited_required", rules)

    def test_empty_cards_cited_rejected(self):
        rules = self._rules(_result(cards=[]))
        self.assertIn("cards_cited_required", rules)

    def test_known_card_id_passes(self):
        rules = self._rules(_result(cards=["cpp-01"]))
        self.assertNotIn("cards_cited_required", rules)
        self.assertNotIn("cards_cited_unknown_id", rules)
        self.assertNotIn("cards_cited_id_format", rules)

    def test_unknown_card_id_rejected_with_membership_rule(self):
        rules = self._rules(_result(cards=["cpp-99"]))
        self.assertIn("cards_cited_unknown_id", rules)

    def test_malformed_id_rejected_with_format_rule(self):
        rules = self._rules(_result(cards=["DanglingRef"]))
        self.assertIn("cards_cited_id_format", rules)

    def test_other_tag_escape_hatch_passes(self):
        rules = self._rules(_result(cards=["other:plugin-loader"]))
        self.assertNotIn("cards_cited_required", rules)
        self.assertNotIn("cards_cited_id_format", rules)

    def test_without_catalog_only_format_is_enforced(self):
        # Honest degradation: no catalog in ctx => membership cannot be
        # checked; a well-formed but unknown id still passes format.
        rules = self._rules(_result(cards=["cpp-01"]), allowed=None)
        self.assertNotIn("cards_cited_unknown_id", rules)

    def test_prove_kind_is_exempt(self):
        rules = self._rules(_result(kind="prove", omit=True))
        self.assertNotIn("cards_cited_required", rules)



class TestPacketsStateMembershipNote(unittest.TestCase):

    def test_verify_contract_states_membership_rule(self):
        from auditkit.analysis.packets import PacketBuilder
        unit = {
            "unit_id": "u-obs",
            "schema": "observed_read",
            "paths": ["a.cpp"],
            "ranges": [{"path": "a.cpp", "line_start": 1, "line_end": 3}],
        }
        contents = {"a.cpp": "int f() { return 0; }\nint g() { return f(); }\nint h() { return g(); }\n"}
        packet, _, _ = PacketBuilder().build_packet("verify", "snp-1", unit, contents)
        contract = packet["output_contract"]
        self.assertIn("validated at submit", contract)
        self.assertIn("every id must come from the catalog", contract)


if __name__ == "__main__":
    unittest.main()
