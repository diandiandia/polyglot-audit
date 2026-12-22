"""Four-campaign retrospective fix batch 2 (RUN-LESSONS 4run): prepare-time
budget projection, patch-holes budget-gap forwarding, mid-run provisional
finding counts, and sustained-load probe soak. Each closes an operational
gap a real campaign hit (verify/escalate top-ups every run, hand-computed
patch budgets, no mid-run severity visibility, probe pulses passing while
sustained load rate-limited)."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.hosts.concurrency_probe import probe_concurrency_limit  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"

FAIL_RATE = "rate"


def _level(n, *, ok=True, kinds=None, latency=0.01):
    return {"n": n, "ok": ok, "kinds": kinds if kinds is not None else ["success"] * n,
            "latency_median": latency}


class TestPrepareBudgetProjection(unittest.TestCase):
    """RUN-LESSONS 4run L1/L2: prepare projects verify/escalate demand from the
    hunt fan-out estimate and warns with the exact top-up when seeds project
    short — every one of nine real campaigns needed these mid-run top-ups."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="retro-projection-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _config(self, budgets_extra):
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        for i in range(3):
            (target / "src" / f"mod_{i}.py").write_text(
                "import pickle\n\n\ndef handle(p):\n    return pickle.loads(p)\n",
                encoding="utf-8",
            )
        budgets = {"bucket_1_hunt": 6, "bucket_3_escalate": 0}
        budgets.update(budgets_extra)
        return {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": budgets,
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def test_envelope_carries_demand_projection_keys(self):
        config = self._config({"bucket_2_verify": 400})
        envelope = self.app.prepare(self.temp_dir / "target", Path(config["run_dir"]), config)
        est = envelope["est_hunt_packets"]
        import math
        self.assertEqual(envelope["est_verify_demand"], math.ceil(est * 4.4))
        self.assertEqual(envelope["est_escalate_demand"], max(4, math.ceil(est * 0.5)))

    def test_short_verify_seed_warns_with_exact_top_up(self):
        config = self._config({"bucket_2_verify": 3})
        envelope = self.app.prepare(self.temp_dir / "target", Path(config["run_dir"]), config)
        est = envelope["est_hunt_packets"]
        self.assertGreater(envelope["est_verify_demand"], 3)
        warnings = " ".join(envelope["warnings"])
        self.assertIn("bucket_2_verify limit 3 projects short", warnings)
        self.assertIn("resume --top-up bucket_2_verify=", warnings)
        self.assertIn(str(est), warnings)

    def test_provisioned_seed_emits_no_verify_warning(self):
        config = self._config({"bucket_2_verify": 400})
        envelope = self.app.prepare(self.temp_dir / "target", Path(config["run_dir"]), config)
        self.assertFalse(
            [w for w in envelope["warnings"] if "bucket_2_verify limit" in w],
            f"provisioned seed must not warn; warnings={envelope['warnings']}",
        )


class TestPatchReceiptBudgetGap(unittest.TestCase):
    """RUN-LESSONS 4run L7: the patch-holes receipt forwards the top-up need
    (a real drain round stalled on 226 patch tasks vs 166 hunt budget)."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="retro-patchgap-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_receipt_discloses_budget_gap_with_suggestion(self):
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        for i in range(3):
            (target / "src" / f"mod_{i}.py").write_text(
                "import pickle\n\n\ndef handle(p):\n    return pickle.loads(p)\n",
                encoding="utf-8",
            )
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 1, "bucket_2_verify": 4, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        self.app.activate(prep["run_id"], Path(config["run_dir"]))
        # Force the starvation shape deterministically: empty the hunt bucket.
        conn = get_db_connection(Path(config["run_dir"]) / "events.db")
        try:
            conn.execute("UPDATE budget_dimensions SET limit_val = settled WHERE dimension = 'bucket_1_hunt'")
        finally:
            conn.close()
        res = self.app.resume("", run_dir=config["run_dir"], patch_holes=True)
        receipt = res["patch_holes"]
        self.assertGreater(receipt["tasks_enqueued"], receipt["bucket_1_remaining"])
        gap = receipt["budget_gap"]
        self.assertEqual(
            gap["short_by"], receipt["tasks_enqueued"] - receipt["bucket_1_remaining"]
        )
        self.assertIn("bucket_1_hunt=", gap["suggested_top_up"])
        self.assertIn("verify_sync_rule", gap["note"])

    def test_receipt_omits_gap_when_budget_sufficient(self):
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "mod.py").write_text(
            "import pickle\n\n\ndef handle(p):\n    return pickle.loads(p)\n", encoding="utf-8"
        )
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 50, "bucket_2_verify": 50, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        self.app.activate(prep["run_id"], Path(config["run_dir"]))
        res = self.app.resume("", run_dir=config["run_dir"], patch_holes=True)
        self.assertNotIn("budget_gap", res["patch_holes"])


class TestProvisionalFindings(unittest.TestCase):
    """RUN-LESSONS 4run L5: mid-run status exposes verdict counts with an
    explicit uncalibrated basis; P0-P3 ratings stay finalize-only."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="retro-provisional-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_status_counts_verdicts_with_uncalibrated_basis(self):
        target = self.temp_dir / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "mod.py").write_text(
            "import pickle\n\n\ndef handle(p):\n    return pickle.loads(p)\n", encoding="utf-8"
        )
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.temp_dir / "run"),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 4, "bucket_2_verify": 4, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = self.app.prepare(target, Path(config["run_dir"]), config)
        run_id = prep["run_id"]
        conn = get_db_connection(Path(config["run_dir"]) / "events.db")
        try:
            for i, verdict in enumerate(("confirmed", "confirmed", "needs_validation", "rejected")):
                conn.execute(
                    "INSERT INTO findings (run_id, finding_id, verdict, evidence_level, "
                    "fingerprint_digest, finding_json) VALUES (?, ?, ?, 'E1', ?, '{}')",
                    (run_id, f"F-{i:04d}", verdict, f"fp-{i}"),
                )
        finally:
            conn.close()

        status = self.app.status(run_id, run_dir=config["run_dir"])
        prov = status["provisional_findings"]
        self.assertEqual(prov["confirmed"], 2)
        self.assertEqual(prov["needs_validation"], 1)
        self.assertEqual(prov["rejected"], 1)
        self.assertIn("finalize", prov["basis"])
        # No severity/priority projection leaks into the provisional shape.
        self.assertFalse(any(k in prov for k in ("severity", "rating", "priority")))


class TestProbeSustainedSoak(unittest.TestCase):
    """RUN-LESSONS 4run L9: a ladder that pulses clean at level N must still
    be soaked at that width — a real campaign's sustained load rate-limited
    at a level the pulse probe passed."""

    def test_sustained_rate_limit_demotes_ceiling_and_discloses(self):
        calls = {"n": 0}

        def level_fn(n):
            # Ladder levels (1,2,4,8) pass clean; soak re-runs at the winning
            # level and trips the account limit on its first round.
            calls["n"] += 1
            if calls["n"] > 4:
                return _level(n, ok=False, kinds=["success"] * (n - 1) + [FAIL_RATE])
            return _level(n, ok=True)

        r = probe_concurrency_limit(object(), requested_cap=8, run_level_fn=level_fn)
        self.assertEqual(r["ceiling"], 4)
        self.assertEqual(r["stop_reason"], "sustained_rate_limited")
        self.assertTrue(r["soak"]["demoted"])
        self.assertIn("rate", r["soak"]["kinds"])
        self.assertEqual(r["effective"], max(1, int(4 * 0.75)))

    def test_clean_soak_passes_through(self):
        r = probe_concurrency_limit(
            object(), requested_cap=4, run_level_fn=lambda n: _level(n, ok=True)
        )
        self.assertEqual(r["ceiling"], 4)
        self.assertEqual(r["stop_reason"], "requested_reached")
        self.assertFalse(r["soak"]["demoted"])
        self.assertEqual(r["soak"]["rounds"], 2)


if __name__ == "__main__":
    unittest.main()
