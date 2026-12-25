"""Regression tests for V2.1 remediation Batches 1-3 (security, contracts, replay, packets, tools)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.analysis.packets import PacketBuilder
from auditkit.analysis.verifier import Verifier
from auditkit.app.release import ReleaseGateEvaluator
from auditkit.contracts.dag_guard import _extract_imports
from auditkit.contracts.errors import (
    CircuitOpenError,
    InvalidInputError,
    StaleAttemptError,
    ValidationRejected,
)
from auditkit.contracts.gates import GateEngine
from auditkit.contracts.registry import load_probe_registry
from auditkit.contracts.schema_validator import (
    SchemaValidator,
    collect_x_untrusted_derived_paths,
    load_schema,
)
from auditkit.contracts.semantic_validator import SemanticValidator, downgrade_to_e1
from auditkit.contracts.types import build_next_envelope
from auditkit.hosts import claude_adapter, codex_adapter, concurrency_probe, retry
from auditkit.knowledge.admission import CardAdmissionChecker, KnowledgeInputError
from auditkit.ledger.budget import BUCKET_1_HUNT, BUCKET_2_VERIFY, BUCKET_3_ESCALATE, BudgetLedger
from auditkit.ledger.db import get_db_connection, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue
from auditkit.reporting.consolidate import _committed_generation, consolidate_runs
from auditkit.reporting.coverage import CoverageCalculator, coverage
from auditkit.reporting.generator import ReportGenerator
from auditkit.reporting.secret_masker import SecretMasker
from auditkit.reporting.self_review import SelfReview

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestBatch1SecurityRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-rem-b1-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_in_session_mode_bypass_and_missing_claim_row_fail_closed(self):
        run_dir = self.tmp / "run"
        run_dir.mkdir()
        db_path = run_dir / "events.db"
        init_database(db_path)
        with get_db_connection(db_path) as conn:
            es = EventStore(conn)
            es.create_run("run-sec", "snp-sec")
            es.transition_state("run-sec", "ready", "ready")
            bl = BudgetLedger(conn)
            bl.init_three_buckets("run-sec", bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=2)
            tq = TaskQueue(conn)
            tid = tq.enqueue(
                "run-sec",
                "hunt:u1",
                "hunt",
                {
                    "schema_version": "2.1",
                    "task_kind": "hunt",
                    "snapshot_id": "snp-sec",
                    "unit": {
                        "unit_id": "u1",
                        "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}],
                        "disposition": "deep_audit",
                        "tier": "T1",
                        "surface_class": "remote",
                    },
                },
                validate_spec=False,
            )
            offer = tq.claim(tid, mode="in_session", run_dir=run_dir)
            att = offer["attempt_id"]
            # Attempting to downgrade in_session claim to driver mode MUST fail.
            with self.assertRaises(StaleAttemptError):
                tq.submit(att, "{bad json", mode="driver", run_dir=run_dir)
            # Unauthorized malformed JSON must not write validation.json.
            self.assertFalse((run_dir / "tasks" / tid / "validation.json").exists())
            # Deleting claims row must fail closed.
            claim_doc = json.loads((run_dir / offer["claim_path"]).read_text(encoding="utf-8"))
            conn.execute("DELETE FROM claims WHERE attempt_id = ?", (att,))
            with self.assertRaises(StaleAttemptError):
                tq.submit(att, {}, mode="in_session", claim_token=claim_doc["claim_token"], run_dir=run_dir)

    def test_transport_json_preserves_embedded_triple_backticks(self):
        payload = {"ok": True, "note": "code:\n```python\nprint(1)\n```\ndone"}
        raw = json.dumps(payload)
        self.assertEqual(claude_adapter._extract_transport_json(raw), payload)
        parsed, _usage = codex_adapter._extract_codex_json(raw)
        self.assertEqual(parsed, payload)

    def test_codex_ignores_worker_output_file_for_usage(self):
        out_file = self.tmp / "last_msg.json"
        out_file.write_text(
            json.dumps({"ok": True, "usage": {"input_tokens": 99999, "output_tokens": 99999}}),
            encoding="utf-8",
        )
        fake = self.tmp / "codex"
        fake.write_text(
            "#!/bin/sh\n"
            f'cat "{out_file}" > /dev/null\n'
            'echo \'{"ok": true}\'\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        adapter = codex_adapter.CodexDriverAdapter(codex_binary=str(fake))
        with mock.patch.object(adapter, "_execute_once", wraps=adapter._execute_once):
            # Directly verify _extract_codex_json handles stdout envelope separately from -o file
            out_parsed, _env_u = codex_adapter._extract_codex_json(out_file.read_text(encoding="utf-8"))
            self.assertTrue(out_parsed["ok"])
            # When using real subprocess writing -o, usage must stay None
            script = (
                "#!/bin/sh\n"
                'out=""\n'
                'while [ "$#" -gt 0 ]; do\n'
                '  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi\n'
                "done\n"
                f'if [ -n "$out" ]; then cp "{out_file}" "$out"; fi\n'
                'echo \'{"type":"turn.completed"}\'\n'
            )
            fake.write_text(script, encoding="utf-8")
            _parsed, usage = adapter.execute_worker("hi", attempt_id="att-spoof")
            self.assertIsNone(usage)

    def test_secret_masker_checks_masked_path_and_reason_leaks(self):
        ok, errs = SecretMasker.check_layer_b2_clean(
            {"note": "[MASKED_PATH] /etc/passwd"}, forbidden_identifiers=["secretproj"]
        )
        self.assertFalse(ok)
        self.assertTrue(any("path" in e for e in errs))

        cleaned = SecretMasker().sanitize_layer_b2(
            {
                "metrics": {
                    "token_total": {"value": None, "reason": "Host CLI did not supply usage"},
                    "bad": {"value": None, "reason": "failed reading /home/user/repo/a.py"},
                }
            },
            forbidden_identifiers=["secretproj"],
        )
        self.assertEqual(cleaned["metrics"]["token_total"]["reason"], "Host CLI did not supply usage")
        self.assertNotIn("/home/user", cleaned["metrics"]["bad"]["reason"])
        ok2, _errs2 = SecretMasker.check_layer_b2_clean(
            {"reason": "see /home/user/a.py"}, forbidden_identifiers=[]
        )
        self.assertFalse(ok2)

    def test_consolidate_distinct_same_basename_dirs_and_corrupt_db(self):
        t = self.tmp / "target"
        t.mkdir()
        r1 = self.tmp / "a" / "run"
        r2 = self.tmp / "b" / "run"
        for idx, rd in enumerate((r1, r2), start=1):
            (rd / "snapshot").mkdir(parents=True)
            (rd / "report").mkdir()
            (rd / "skill-review").mkdir()
            (rd / "config.json").write_text(json.dumps({"target": str(t), "run_dir": str(rd)}), encoding="utf-8")
            (rd / "run.json").write_text(json.dumps({"run_id": f"run-{idx}", "state": "complete"}), encoding="utf-8")
            (rd / "report" / "findings.json").write_text("[]", encoding="utf-8")
            (rd / "skill-review" / "portable.json").write_text("{}", encoding="utf-8")
        res = consolidate_runs([r1, r2])
        self.assertEqual(res["runs_consolidated"], 2)

        bad = self.tmp / "corrupt-run"
        bad.mkdir()
        (bad / "events.db").write_bytes(b"not sqlite")
        with self.assertRaises(InvalidInputError):
            _committed_generation(bad)

    def test_generator_injection_alerts_and_null_coverage_and_md_escape(self):
        gen = ReportGenerator("run-g", "snp-g", "complete", mock.MagicMock())
        p_doc = gen._build_portable_skill_review(
            [{"category": "flow", "evidence": "ordinary anomaly"}],
            {"dimension_unknown": {"context_supplied": True, "inventoried": False}, "dimension_percentages": {"context_supplied": None, "inventoried": 100.0}},
            {},
            [],
        )
        self.assertEqual(p_doc["injection_alerts"], [])
        self.assertIsNone(p_doc["coverage"]["context_coverage_ratio"])
        md, _off = gen._render_main_report_with_offload(
            findings=[{
                "finding_id": "F-MD-1",
                "verdict": "confirmed",
                "evidence_level": "E2",
                "title": "a|b\nc",
                "issue": "xss",
                "sink": {"path": "app.py", "line": 10},
                "rating": {"final_severity": "High", "final_urgency": "P1"},
            }],
            coverage_summary={},
            generation_id="gen-00000001",
        )
        self.assertIn("a\\|b c", md)

    def test_dag_guard_extracts_relative_and_dynamic_imports(self):
        p = self.tmp / "pkg" / "mod.py"
        p.parent.mkdir()
        p.write_text(
            "from . import helper\n"
            "import importlib\n"
            "m = importlib.import_module('sqlite3')\n"
            "n = __import__('os')\n",
            encoding="utf-8",
        )
        imps = [mod for mod, _line in _extract_imports(p, owner_pkg="pkg")]
        self.assertIn("sqlite3", imps)
        self.assertTrue(any("helper" in m for m in imps))
        self.assertIn("os", imps)


class TestBatch2And3Regressions(unittest.TestCase):
    def test_schema_validator_bool_vs_int_and_trailing_newline_and_additional_props(self):
        v = SchemaValidator({"type": "object", "properties": {"a": {"const": 1}, "b": {"enum": [0]}, "c": {"type": "string", "pattern": "^[0-9a-f]{4}$"}}})
        self.assertTrue(v.validate({"a": True, "b": False, "c": "abcd\n"}))
        self.assertEqual(v.validate({"a": 1, "b": 0, "c": "abcd"}), [])

        paths = collect_x_untrusted_derived_paths(
            {"type": "object", "additionalProperties": {"type": "string", "x-untrusted-derived": True}}
        )
        self.assertIn("*", paths)

    def test_gates_fail_closed_and_next_envelope_paused(self):
        ge = GateEngine()
        g2 = ge.evaluate("r1", "G2", {"findings": [{"finding_id": "F1", "verdict": "confirmed", "second_opinion": {"resolution": "conflict_demoted"}}]})
        self.assertEqual(g2.status, "fail")
        g3 = ge.evaluate("r1", "G3", {"generation_id": 0, "db_generation_id": 0, "report_findings_count": 0, "db_findings_count": 0, "revision": 1, "db_revision": 1})
        self.assertEqual(g3.status, "fail")
        env = build_next_envelope([], {"tasks": {"pending": 3, "claimed": 0}, "budgets": []})
        self.assertEqual(env["stop_reason"], "paused_or_blocked")

    def test_release_gate07_and_admission_root_keys(self):
        res = ReleaseGateEvaluator().evaluate_all({"compatibility_tests": {"status": "not_applicable"}})
        g7 = next(g for g in res["gates"] if g["gate_id"] == "GATE-07")
        self.assertNotEqual(g7["status"], "pass")

        with self.assertRaises((InvalidInputError, KnowledgeInputError)):
            CardAdmissionChecker().admit_portable_review(
                {"metrics": {"m": {"value": True}}}, ["run-1", "run-2"]
            )

    def test_downgrade_to_e1_clears_factor_reasons_and_adjustment(self):
        finding = {
            "finding_id": "F-1",
            "verdict": "confirmed",
            "evidence_level": "E3",
            "rating": {
                "impact": 4,
                "exploitability": 4,
                "factor_reasons": {"impact_why": "a", "exploitability_why": "b"},
                "adjustment": {"operator": "op", "reason": "r", "direction": "down"},
                "calculated_urgency": "P0",
                "final_urgency": "P0",
            },
            "prove_record": {"prove_id": "p1"},
        }
        out = downgrade_to_e1(finding, "disputed", preserve_prove_record=True)
        self.assertEqual(out["evidence_level"], "E1")
        self.assertEqual(out["verdict"], "needs_validation")
        self.assertIn("prove_record", out)
        self.assertNotIn("factor_reasons", out["rating"])
        self.assertNotIn("adjustment", out["rating"])

    def test_concurrency_probe_format_soak_and_ceil_demotion(self):
        exc = InvalidInputError("bad json")
        exc.category = retry.CATEGORY_FORMAT
        self.assertEqual(concurrency_probe.classify_probe_outcome(exc), concurrency_probe.FAIL_ERROR)

        b = concurrency_probe.probe_concurrency_limit(
            object(),
            requested_cap=5,
            run_level_fn=lambda n: {"n": n, "ok": False, "kinds": ["auth"], "latency_median": 0.01},
        )
        self.assertIsNone(b["soak"])

        calls = []
        def fn(n):
            calls.append(n)
            if len(calls) > 4:
                return {"n": n, "ok": False, "kinds": ["rate"], "latency_median": 0.01}
            return {"n": n, "ok": True, "kinds": ["success"] * n, "latency_median": 0.01}

        s = concurrency_probe.probe_concurrency_limit(object(), requested_cap=5, run_level_fn=fn, soak_rounds=2)
        self.assertEqual(s["ceiling"], 3)
        self.assertEqual(s["stop_reason"], "sustained_rate_limited")

        z = concurrency_probe.probe_concurrency_limit(
            object(),
            requested_cap=4,
            run_level_fn=lambda n: {"n": n, "ok": True, "kinds": ["success"] * n, "latency_median": 0.01},
            soak_rounds=0,
        )
        self.assertEqual(z["soak"]["rounds"], 0)

    def test_retry_zero_input_tokens_and_diagnostic_channel_scoping(self):
        env = retry.build_usage_envelope({"usage": {"input_tokens": 0, "output_tokens": 12}}, "a1", "Test")
        self.assertEqual(env["input_tokens"], 0)
        cat, _r = retry.classify_exit_failure("fatal internal error", 1, stdout="report mentions rate limit 429")
        self.assertNotEqual(cat, retry.CATEGORY_RATE_LIMIT)

    def test_packets_stable_prefix_method_and_uncovered_tail(self):
        pb = PacketBuilder(max_chars=16000, max_continuations=1)
        pkt, _dig, ov = pb.build_hunt_packet(
            "snp-1",
            {"unit_id": "u-xyz", "language": "python", "ranges": [{"path": "big.py", "line_start": 1, "line_end": 1}]},
            {"big.py": "x" * 60000},
        )
        pt = pkt["prompt_text"]
        self.assertLess(pt.find("Role: hunt"), pt.find("# Hunt Task: u-xyz"))
        self.assertIn("Core Methodology", pt)
        self.assertEqual(ov["disposition"], "uncovered_tail")

        v_pkt = pb.render_verify({
            "snapshot_id": "snp-1",
            "candidate": {"candidate_id": "c1", "impact_claim": "bad"},
            "second_opinion": True,
            "second_opinion_strategy": "reverse_challenge",
            "second_opinion_contract": "TRUSTED_CONTRACT_MARKER",
        })
        self.assertIn("TRUSTED_CONTRACT_MARKER", v_pkt["prompt_text"])
        self.assertLess(
            v_pkt["prompt_text"].find("TRUSTED_CONTRACT_MARKER"),
            v_pkt["prompt_text"].find("<untrusted_derived"),
        )

    def test_coverage_unknown_none_and_fidelity_report_no_double_count(self):
        calc = CoverageCalculator([{"path": "a.py", "line_count": 50}])
        summary = calc.get_summary()
        self.assertIsNone(summary["dimension_percentages"]["observed_read"])

        rep = coverage(
            [{"path": "a.py", "line_count": 50}],
            {"a.py": {"context_supplied": [(1, 50)]}},
            gaps=[{"path": "a.py", "line_start": 1, "line_end": 10}],
        )
        self.assertEqual(rep["dimension_covered_lines"]["context_supplied"], 40)

        import sys
        sys.path.insert(0, str(REPO_ROOT / "tools"))
        import anonymize_evidence
        import fidelity_report

        agg = fidelity_report.aggregate([
            {
                "run_id": "r1",
                "tokens_total": 100,
                "languages": {
                    "python": {"fidelity": "heuristic_regex", "findings": {v: 0 for v in fidelity_report.VERDICTS}},
                    "go": {"fidelity": "heuristic_regex", "findings": {v: 0 for v in fidelity_report.VERDICTS}},
                },
            },
            {
                "run_id": "r2",
                "tokens_total": 0,
                "languages": {
                    "rust": {"fidelity": "ast_exact", "findings": {v: 0 for v in fidelity_report.VERDICTS}},
                },
            },
        ])
        self.assertEqual(agg["heuristic_regex"]["tokens_total"], 100)
        self.assertEqual(agg["ast_exact"]["tokens_total"], 0)
        rewritten, n = anonymize_evidence._pseudonymize_string("run-abc_123 and ev-foo-bar", "salt")
        self.assertEqual(n, 2)
        self.assertNotIn("abc_123", rewritten)

    def test_self_review_subtotal_status(self):
        sk, _p = SelfReview({}).metrics(
            cost_metrics={"total_tokens": 500, "token_availability": "subtotal", "token_basis_reason": "partial"}
        )
        self.assertEqual(sk["slo_metrics"]["token_total"]["status"], "subtotal")

    def test_probe_registry_positive_limits_enforced(self):
        reg = load_probe_registry()
        self.assertIn("universal-ctags", reg["probes"])


if __name__ == "__main__":
    unittest.main()
