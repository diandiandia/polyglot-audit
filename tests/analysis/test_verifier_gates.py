"""DSR-027 / DSR-061 / DSR-062: verify task API, E2 attempt gate, second-opinion
tightening, and bounded variant search."""

import json
import unittest

from auditkit.analysis.verifier import Verifier, bounded_variant_search
from auditkit.contracts.errors import InvalidInputError


def _candidate(sev: str = "critical") -> dict:
    impact, exploitability = (4, 4) if sev == "critical" else (1, 1)
    return {
        "candidate_id": "cand-1",
        "source": {"path": "app.py", "line": 10, "symbol": "get_input", "kind": "http"},
        "sink": {"path": "db.py", "line": 40, "symbol": "query", "kind": "sqli"},
        "steps": [
            {"path": "app.py", "line": 10, "role": "source", "note": "read"},
            {"path": "db.py", "line": 40, "role": "sink", "note": "exec"},
        ],
        "provenance": {"hunt_tasks": ["t1"], "hunt_attempt_id": "attempt-hunt-1"},
    }


class TestVerifyTask(unittest.TestCase):

    def test_build_verify_task_produces_verify_kind_spec(self):
        verifier = Verifier()
        spec = verifier.build_verify_task(_candidate())
        self.assertEqual(spec["task_kind"], "verify")
        self.assertEqual(spec["role"], "verify")
        self.assertEqual(spec["candidate_id"], "cand-1")
        self.assertTrue(spec["requires_new_attempt"])
        self.assertIn("verify_attempt_id", spec["output_contract"])
        self.assertEqual(spec["input"]["hunt_tasks"], ["t1"])

    def test_build_verify_task_requires_candidate_id(self):
        with self.assertRaises(InvalidInputError):
            Verifier().build_verify_task({"source": {}})


class TestE2AttemptGate(unittest.TestCase):

    def test_confirmed_requires_verify_attempt_when_gate_enforced(self):
        verifier = Verifier(enforce_attempt_gate=True)
        with self.assertRaises(InvalidInputError):
            verifier.create_finding_from_candidate(
                _candidate(), "confirmed", "t-v1", impact=4, exploitability=4,
                impact_why="Unauthenticated query execution on attacker data",
                exploitability_why="HTTP parameter reaches the sink unchecked",
            )

    def test_confirmed_rejects_reused_hunt_attempt(self):
        verifier = Verifier(enforce_attempt_gate=True)
        with self.assertRaises(InvalidInputError):
            verifier.create_finding_from_candidate(
                _candidate(),
                "confirmed",
                "t-v1",
                impact=4,
                exploitability=4,
                impact_why="Unauthenticated query execution on attacker data",
                exploitability_why="HTTP parameter reaches the sink unchecked",
                verify_attempt_id="attempt-hunt-1",
            )

    def test_confirmed_with_fresh_attempt_succeeds(self):
        verifier = Verifier(enforce_attempt_gate=True)
        finding = verifier.create_finding_from_candidate(
            _candidate(),
            "confirmed",
            "t-v1",
            impact=4,
            exploitability=4,
            impact_why="Unauthenticated query execution on attacker data",
            exploitability_why="HTTP parameter reaches the sink unchecked",
            verify_attempt_id="attempt-verify-1",
        )
        self.assertEqual(finding["verdict"], "confirmed")
        self.assertEqual(finding["evidence_level"], "E2")
        self.assertEqual(
            finding["provenance"]["verify_attempt_id"], "attempt-verify-1"
        )

    def test_v21_default_gate_requires_verify_attempt_id(self):
        """SWR21-020: V2.1 Verifier enforces verify_attempt_id by default."""
        verifier = Verifier()
        with self.assertRaises(InvalidInputError):
            verifier.create_finding_from_candidate(
                _candidate(), "confirmed", "t-v1", impact=4, exploitability=4,
                impact_why="Unauthenticated query execution on attacker data",
                exploitability_why="HTTP parameter reaches the sink unchecked",
            )

    def test_adjudicate_soft_caps_and_external_promotion(self):
        verifier = Verifier()
        many_hops_cand = dict(_candidate())
        many_hops_cand["steps"] = (
            [{"path": "app.py", "line": 1, "role": "source", "note": "s"}]
            + [{"path": "app.py", "line": i + 2, "role": "hop", "note": f"h{i}"} for i in range(8)]
            + [{"path": "db.py", "line": 40, "role": "sink", "note": "k"}]
        )
        res = verifier.adjudicate({
            "candidate": many_hops_cand,
            "verdict": "confirmed",
            "verify_attempt_id": "att-v1",
            "impact_why": "x",
            "exploitability_why": "y",
            "soft_caps": {"max_hops": 4},
        })
        self.assertEqual(res["finding"]["verdict"], "needs_validation")
        self.assertIn("soft_cap_truncated", res["finding"]["blockers"])
        self.assertEqual(res["gaps"][0]["gap_kind"], "soft_cap_truncated")

        promoted = verifier.adjudicate({
            "finding": res["finding"],
            "external_adjudication": {
                "verdict": "confirmed",
                "source": many_hops_cand["source"],
                "sink": many_hops_cand["sink"],
                "steps": many_hops_cand["steps"],
                "remediation": {"summary": "Use parameterized query"},
                "impact": 4,
                "exploitability": 4,
                "impact_why": "Confirmed via external trace",
                "exploitability_why": "Directly reachable without auth",
            },
            "verify_attempt_id": "att-adj-99",
        })
        self.assertEqual(promoted["finding"]["verdict"], "confirmed")
        self.assertEqual(promoted["finding"]["evidence_level"], "E2")


class TestSecondOpinionGate(unittest.TestCase):

    def _confirmed_finding(self, verifier: Verifier, severity: str) -> dict:
        cand = _candidate(severity)
        kwargs = dict(impact=4, exploitability=4)
        if severity != "critical":
            kwargs = dict(impact=1, exploitability=1)
        return verifier.create_finding_from_candidate(
            cand, "confirmed", "t-v1", verify_attempt_id="att-v1",
            impact_why="observed impact on the studied path",
            exploitability_why="observed reachability without a guard",
            **kwargs
        )

    def test_only_high_or_critical_accepted(self):
        verifier = Verifier()
        finding = self._confirmed_finding(verifier, "low")  # severity Info
        with self.assertRaises(InvalidInputError):
            verifier.adjudicate_second_opinion(finding, "confirmed", "Looks fine")

    def test_agreement_corroborates_and_preserves_both_sides(self):
        verifier = Verifier()
        finding = self._confirmed_finding(verifier, "critical")
        out = verifier.adjudicate_second_opinion(finding, "confirmed", "Trace reproduced")
        self.assertEqual(out["verdict"], "confirmed")
        so = out["second_opinion"]
        self.assertEqual(so["resolution"], "corroborated")
        self.assertEqual(so["primary"]["verdict"], "confirmed")
        self.assertEqual(so["secondary"]["verdict"], "confirmed")
        self.assertEqual(so["secondary"]["anchor"], {})
        self.assertEqual(so["primary"]["anchor"]["path"], "db.py")

    def test_conflict_structured_and_demoted(self):
        verifier = Verifier()
        finding = self._confirmed_finding(verifier, "critical")
        out = verifier.adjudicate_second_opinion(
            finding,
            "rejected",
            "Sanitizer observed on line 25",
            second_opinion_anchor={"path": "db.py", "line": 25},
        )
        self.assertEqual(out["verdict"], "needs_validation")
        self.assertEqual(out["evidence_level"], "E1")
        so = out["second_opinion"]
        self.assertEqual(so["resolution"], "conflict_demoted")
        # Both sides preserved structurally with verdict + evidence + anchor
        self.assertEqual(so["primary"]["verdict"], "confirmed")
        self.assertEqual(so["primary"]["anchor"], {"path": "db.py", "line": 40})
        self.assertTrue(so["primary"]["evidence"])
        self.assertEqual(so["secondary"]["verdict"], "rejected")
        self.assertEqual(
            so["secondary"]["evidence"]["rationale"], "Sanitizer observed on line 25"
        )
        self.assertEqual(so["secondary"]["anchor"], {"path": "db.py", "line": 25})

    def test_e3_second_opinion_conflict_demotion_records_e3_ratchet(self):
        verifier = Verifier(enforce_attempt_gate=False)
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=4, exploitability=3,
            impact_why="Arbitrary write", exploitability_why="Direct route input",
            verify_attempt_id="attempt-verify-1",
        )
        finding["evidence_level"] = "E3"
        finding["prove_record"] = {"prove_id": "p-1", "finding_id": finding["finding_id"], "sandbox_verified": True}
        demoted = verifier.adjudicate_second_opinion(
            finding, "rejected", "Second opinion disputes reachability",
            second_opinion_anchor={"path": "db.py", "line": 25},
        )
        self.assertEqual(demoted["verdict"], "needs_validation")
        self.assertEqual(demoted["evidence_level"], "E1")
        self.assertIn("prove_record", demoted)
        self.assertEqual(demoted["evidence_history"][-1]["from_level"], "E3")
        self.assertEqual(demoted["evidence_history"][-1]["to_level"], "E1")


class TestFactorReasonDemotion(unittest.TestCase):
    """SWR-011 / DSR-028: 缺失因子或理由拒绝定级.

    The canned factor-reason fallbacks ("Demonstrated sensitive sink
    reachability" / "Attacker input unchecked") fabricated the observed
    justification for a severity grade. A confirmed claim without a
    non-empty impact_why / exploitability_why now degrades honestly to
    needs_validation with the concrete gap in blockers — never a canned
    grade, and never a crash that loses the finding.
    """

    def test_confirmed_without_impact_why_demotes_to_needs_validation(self):
        verifier = Verifier(enforce_attempt_gate=True)
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=4, exploitability=4,
            exploitability_why="HTTP parameter reaches the sink unchecked",
            verify_attempt_id="attempt-verify-1",
        )
        self.assertEqual(finding["verdict"], "needs_validation")
        self.assertEqual(finding["evidence_level"], "E1")
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("impact_why", finding["validation_plan"])
        self.assertNotIn("factor_reasons", finding["rating"])
        self.assertNotIn("calculated_urgency", finding["rating"])
        self.assertNotIn("final_urgency", finding["rating"])
        self.assertTrue(any(
            t["from_level"] == "E2" and t["to_level"] == "E1"
            for t in finding["evidence_history"]
        ), finding.get("evidence_history"))
        # The observed trace is carried into the pending item, not fabricated.
        self.assertEqual(finding["steps"], _candidate()["steps"])
        # A demoted pending item must satisfy the finding contract.
        from auditkit.contracts.semantic_validator import SemanticValidator
        SemanticValidator().validate_finding(finding)

    def test_confirmed_without_exploitability_why_demotes(self):
        verifier = Verifier(enforce_attempt_gate=False)
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=3, exploitability=3,
            impact_why="Session data overwritten on the host",
        )
        self.assertEqual(finding["verdict"], "needs_validation")
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("exploitability_why", finding["validation_plan"])

    def test_confirmed_without_steps_demotes_with_trace_blocker(self):
        """SWR-009: E2 requires per-hop evidence; no canned trace is built."""
        verifier = Verifier(enforce_attempt_gate=False)
        cand = _candidate()
        del cand["steps"]
        finding = verifier.create_finding_from_candidate(
            cand, "confirmed", "t-v1", impact=3, exploitability=3,
            impact_why="observed impact", exploitability_why="observed reach",
        )
        self.assertEqual(finding["verdict"], "needs_validation")
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("per-hop trace steps", finding["validation_plan"])

    def test_blank_reasons_are_treated_as_missing(self):
        verifier = Verifier(enforce_attempt_gate=False)
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=2, exploitability=2,
            impact_why="   ", exploitability_why="",
        )
        self.assertEqual(finding["verdict"], "needs_validation")
        self.assertIn("insufficient_evidence", finding["blockers"])
        self.assertIn("missing rating factor reason: impact_why", finding["validation_plan"])
        self.assertIn("exploitability_why", finding["validation_plan"])

    def test_declared_adjustment_on_demotion_is_recorded_not_silently_dropped(self):
        verifier = Verifier(enforce_attempt_gate=False)
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=3, exploitability=3,
            adjustment={"operator": "op", "reason": "asset criticality", "direction": "up"},
        )
        self.assertEqual(finding["verdict"], "needs_validation")
        self.assertIn(
            "adjustment not applied", finding["validation_plan"],
            "a declared operator adjustment must be recorded as unapplied, "
            "never silently ignored (SR-011)",
        )
        self.assertNotIn("calculated_urgency", finding["rating"])

    def test_attempt_gate_is_checked_before_demotion(self):
        """Missing factor reasons can never bypass the E2 new-attempt gate."""
        verifier = Verifier(enforce_attempt_gate=True)
        with self.assertRaises(InvalidInputError) as ctx:
            verifier.create_finding_from_candidate(
                _candidate(), "confirmed", "t-v1", impact=4, exploitability=4,
                hunt_attempt_id="attempt-hunt-1",
                # no verify_attempt_id AND no factor reasons
            )
        self.assertIn("attempt", str(ctx.exception))


class TestBoundedVariantSearch(unittest.TestCase):

    SNAPSHOT = {
        "db.py": "def query(sql):\n    query(sql)\n",
        "other1.py": "query(user_input)\n",
        "other2.py": "query(more)\n",
        "other3.py": "no match here\n",
    }

    def _confirmed(self) -> dict:
        verifier = Verifier()
        cand = _candidate()
        cand["sink"]["line"] = 2  # db.py:2 is the confirmed sink occurrence
        return verifier.create_finding_from_candidate(
            cand,
            "confirmed",
            "t-v1",
            impact=4,
            exploitability=4,
            impact_why="Unauthenticated query execution on attacker data",
            exploitability_why="HTTP parameter reaches the sink unchecked",
            verify_attempt_id="att-v1",
        )

    def test_finds_variants_excluding_confirmed_location(self):
        finding = self._confirmed()
        result = bounded_variant_search(self.SNAPSHOT, finding)
        paths_lines = [(v["path"], v["line"]) for v in result["variants"]]
        # db.py:2 is the confirmed sink location itself and must be excluded
        self.assertNotIn(("db.py", 2), paths_lines)
        self.assertIn(("db.py", 1), paths_lines)
        self.assertIn(("other1.py", 1), paths_lines)
        self.assertIn(("other2.py", 1), paths_lines)
        self.assertNotIn(("other3.py", 1), paths_lines)
        self.assertEqual(result["searched_files"], 4)
        self.assertEqual(result["total_files"], 4)
        self.assertFalse(result["truncated"])
        for v in result["variants"]:
            self.assertTrue(v["requires_independent_verification"])
            self.assertIn("same sink", v["evidence_requirements"])

    def test_variant_cap_records_truncation_reason(self):
        finding = self._confirmed()
        result = bounded_variant_search(self.SNAPSHOT, finding, max_variants=2)
        self.assertEqual(len(result["variants"]), 2)
        self.assertTrue(result["truncated"])
        self.assertIn("Variant cap 2", result["reason"])

    def test_file_cap_records_unsearched_files(self):
        finding = self._confirmed()
        result = bounded_variant_search(self.SNAPSHOT, finding, max_files=2)
        self.assertEqual(result["searched_files"], 2)
        self.assertEqual(result["total_files"], 4)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["unsearched_files"], ["other2.py", "other3.py"])
        self.assertIn("File cap 2", result["reason"])

    def test_wired_into_confirmed_finding(self):
        verifier = Verifier()
        finding = verifier.create_finding_from_candidate(
            _candidate(),
            "confirmed",
            "t-v1",
            impact=4,
            exploitability=4,
            impact_why="Unauthenticated query execution on attacker data",
            exploitability_why="HTTP parameter reaches the sink unchecked",
            verify_attempt_id="att-v1",
            snapshot_files=self.SNAPSHOT,
        )
        self.assertTrue(finding["variants"])
        coverage = finding["variant_search"]
        self.assertEqual(coverage["searched_files"], 4)
        self.assertEqual(coverage["total_files"], 4)
        self.assertFalse(coverage["truncated"])

    def test_without_snapshot_variants_stay_empty(self):
        verifier = Verifier()
        finding = verifier.create_finding_from_candidate(
            _candidate(), "confirmed", "t-v1", impact=4, exploitability=4,
            impact_why="Unauthenticated query execution on attacker data",
            exploitability_why="HTTP parameter reaches the sink unchecked",
            verify_attempt_id="att-v1",
        )
        self.assertEqual(finding["variants"], [])

    def test_invalid_arguments(self):
        with self.assertRaises(InvalidInputError):
            bounded_variant_search("not-a-dict", {"sink": {"symbol": "x"}})
        with self.assertRaises(InvalidInputError):
            bounded_variant_search(self.SNAPSHOT, {"sink": {"symbol": "x"}}, max_variants=0)


class TestConfirmedObservationFields(unittest.TestCase):
    """SWR-010 / SR-008: attacker, preconditions and remediation are
    worker-observed fields. The earlier revision wrote fixed values into
    every confirmed finding unconditionally ("remote_unauth",
    "Default configuration", generic remediation advice), fabricating attack
    conditions nobody recorded. Pass-through only; absence stays honest."""

    def _confirmed(self, candidate=None, **kwargs):
        base = dict(
            impact=3,
            exploitability=3,
            impact_why="observed impact on the studied path",
            exploitability_why="observed reachability without a guard",
            verify_attempt_id="att-v1",
        )
        base.update(kwargs)
        return Verifier().create_finding_from_candidate(
            _candidate() if candidate is None else candidate,
            "confirmed", "t-v1", **base
        )

    def test_no_recorded_fields_stay_absent_or_not_recorded(self):
        finding = self._confirmed()
        self.assertNotIn("attacker", finding, "attacker must not be fabricated")
        self.assertNotIn("preconditions", finding, "preconditions must not be fabricated")
        remediation = finding["remediation"]
        self.assertEqual(remediation["change"], "not recorded")
        self.assertEqual(remediation["regression_test"], "not recorded")
        # The only factual anchor kept is the observed sink location.
        self.assertIn("db.py", remediation["where"])

    def test_recorded_fields_pass_through_verbatim(self):
        candidate = _candidate()
        candidate["attacker"] = "local_user_with_read_access"
        candidate["preconditions"] = ["debug endpoint enabled by deploy flag"]
        candidate["remediation"] = {
            "where": "db.py:40",
            "change": "parameterise the query and validate the column allow-list",
            "regression_test": "submit a crafted column name and assert rejection",
        }
        finding = self._confirmed(candidate)
        self.assertEqual(finding["attacker"], "local_user_with_read_access")
        self.assertEqual(finding["preconditions"], ["debug endpoint enabled by deploy flag"])
        self.assertEqual(
            finding["remediation"]["change"],
            "parameterise the query and validate the column allow-list",
        )

    def test_explicit_remediation_argument_wins_over_candidate(self):
        candidate = _candidate()
        candidate["remediation"] = {
            "where": "db.py:40", "change": "candidate-level fix", "regression_test": "x",
        }
        finding = self._confirmed(
            candidate,
            remediation={
                "where": "db.py:40",
                "change": "verifier-recorded fix",
                "regression_test": "verify-recorded regression",
            },
        )
        self.assertEqual(finding["remediation"]["change"], "verifier-recorded fix")

    def test_blank_attacker_and_broken_preconditions_not_passed_through(self):
        candidate = _candidate()
        candidate["attacker"] = "   "
        candidate["preconditions"] = ["valid precondition", "   "]
        finding = self._confirmed(candidate)
        self.assertNotIn("attacker", finding)
        self.assertNotIn("preconditions", finding)

    def test_canned_defaults_absent_from_finding(self):
        """The fixed strings themselves never appear on a finding that did
        not record them."""
        finding = self._confirmed()
        blob = json.dumps(finding)
        self.assertNotIn("remote_unauth", blob)
        self.assertNotIn("Default configuration", blob)
        self.assertNotIn("Enforce strict input validation and safe APIs", blob)


if __name__ == "__main__":
    unittest.main()
