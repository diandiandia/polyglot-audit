"""STR21-002 / SDR21-001: producer-side contract gates for formerly dead schemas.

``snapshot_manifest`` and ``unit`` were defined but never validated in
production (dead contract). This pins the wiring added 2026-11-29:

- ``SnapshotManifest.save_json`` validates against the authoritative schema
  before any bytes are written;
- ``plan_run`` validates EVERY planned unit before the plan is published;
- real prepare output conforms (positive), tampered payloads are rejected
  (negative, fail closed).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = REPO_ROOT / "skill" / "scripts"
FIXTURE_APP = REPO_ROOT / "tests" / "fixtures" / "pyapp" / "app"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import ValidationRejected  # noqa: E402
from auditkit.contracts.schema_validator import SchemaValidator, load_schema  # noqa: E402
from auditkit.inventory.slicer import plan_run  # noqa: E402
from auditkit.snapshot.manifest import SnapshotManifest  # noqa: E402

SKILL_DIR = REPO_ROOT / "skill"


def _make_config(target: Path, run_dir: Path) -> dict:
    return {
        "schema_version": "2.1",
        "target": str(target),
        "run_dir": str(run_dir),
        "report_language": "en",
        "coverage_strategy": "exhaustive",
        "scope": {"include": ["*"], "exclude": []},
        "budgets": {"bucket_1_hunt": 6, "bucket_2_verify": 6, "bucket_3_escalate": 2},
        "safety_acceptance": {
            "allow_unverified_execution": False,
            "allow_unverified_network": False,
            "allow_unverified_write": False,
            "user_approved": True,
        },
    }


class TestDeadContractWiring(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dead-contract-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _prepare(self) -> Path:
        run_dir = self.tmp / "run"
        self.app.prepare(FIXTURE_APP, run_dir, _make_config(FIXTURE_APP, run_dir))
        return run_dir

    def test_frozen_manifest_conforms_to_schema(self):
        run_dir = self._prepare()
        manifest_doc = json.loads(
            (run_dir / "snapshot" / "manifest.json").read_text(encoding="utf-8")
        )
        violations = SchemaValidator(load_schema("snapshot_manifest")).validate(manifest_doc)
        self.assertEqual(violations, [], f"published manifest violates schema: {violations[:3]}")

    def test_planned_units_conform_to_schema(self):
        run_dir = self._prepare()
        plan_doc = json.loads((run_dir / "plan" / "plan.json").read_text(encoding="utf-8"))
        validator = SchemaValidator(load_schema("unit"))
        for u in plan_doc.get("units", []):
            violations = validator.validate(u)
            self.assertEqual(
                violations, [],
                f"published unit {u.get('unit_id')} violates schema: {violations[:3]}",
            )

    def test_save_json_rejects_tampered_manifest(self):
        run_dir = self._prepare()
        manifest = SnapshotManifest.load_json(str(run_dir / "snapshot" / "manifest.json"))
        payload = manifest.to_dict()
        payload.pop("root_hash")  # schema-required field removed
        with mock.patch.object(SnapshotManifest, "to_dict", return_value=payload):
            with self.assertRaises(ValidationRejected):
                manifest.save_json(str(self.tmp / "manifest-tampered.json"))
        self.assertFalse((self.tmp / "manifest-tampered.json").is_file())

    def test_plan_run_rejects_malformed_unit(self):
        run_dir = self._prepare()
        manifest = SnapshotManifest.load_json(str(run_dir / "snapshot" / "manifest.json"))
        from auditkit.inventory.slicer import UnitPlanner

        real_create = UnitPlanner.create_units

        def _poisoned(self_planner, *args, **kwargs):
            units = real_create(self_planner, *args, **kwargs)
            if units:
                units[0] = dict(units[0])
                units[0]["disposition"] = "not-a-real-disposition"
                units[0]["tier"] = "T9"
            return units

        with mock.patch.object(UnitPlanner, "create_units", _poisoned):
            with self.assertRaises(ValidationRejected):
                plan_run(
                    manifest,
                    None,
                    SKILL_DIR / "knowledge",
                    strategy="exhaustive",
                    scope={"include": ["*"], "exclude": []},
                    buckets={"bucket_1_hunt": 6, "bucket_2_verify": 6, "bucket_3_escalate": 2},
                    snapshot_root=str(run_dir / "snapshot"),
                )


if __name__ == "__main__":
    unittest.main()


class TestRemainingSchemaWiring(unittest.TestCase):
    """2026-12-11 external review: the wiring guard only pinned 2 of the 8
    authoritative schemas. Every schema with a real producer now gets a
    producer-side positive validation here."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="schema-wiring-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _prepare(self) -> Path:
        run_dir = self.tmp / "run"
        self.app.prepare(FIXTURE_APP, run_dir, _make_config(FIXTURE_APP, run_dir))
        return run_dir

    def test_run_config_conforms_to_schema(self):
        run_dir = self._prepare()
        cfg = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        violations = SchemaValidator(load_schema("run_config")).validate(cfg)
        self.assertEqual(violations, [], f"persisted run_config violates schema: {violations[:3]}")

    def test_run_state_conforms_to_schema(self):
        run_dir = self._prepare()
        state = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        violations = SchemaValidator(load_schema("run_state")).validate(state)
        self.assertEqual(violations, [], f"published run.json violates schema: {violations[:3]}")

    def test_enqueued_task_specs_conform_to_schema(self):
        from auditkit.ledger.db import get_db_connection

        run_dir = self._prepare()
        conn = get_db_connection(run_dir / "events.db")
        try:
            rows = conn.execute("SELECT spec_json FROM tasks").fetchall()
        finally:
            conn.close()
        self.assertTrue(rows, "prepare must enqueue at least the recon task")
        validator = SchemaValidator(load_schema("task_spec"))
        for r in rows:
            spec = json.loads(r["spec_json"])
            violations = validator.validate(spec)
            self.assertEqual(
                violations, [],
                f"enqueued spec violates task_spec schema: {violations[:3]}",
            )

    def test_worker_result_fixture_conforms_to_schema(self):
        from tests.e2e.test_pipeline_closure import candidate_record, hunt_result

        claim = {"task_id": "t-w", "attempt_id": "att-w"}
        result = hunt_result(claim, [candidate_record(claim)])
        violations = SchemaValidator(load_schema("worker_result")).validate(result)
        self.assertEqual(violations, [], f"worker result violates schema: {violations[:3]}")

    def test_derived_finding_conforms_to_schema(self):
        from auditkit.analysis.verifier import Verifier
        from tests.e2e.test_pipeline_closure import candidate_record

        claim = {"task_id": "t-f", "attempt_id": "att-f"}
        cand = candidate_record(claim)
        # Dedup merged this candidate's duplicates onto the representative
        # (service _deduplicate_candidates writes merged_source_ids); the
        # finding provenance must carry the FULL source set, not just the
        # representative id (2026-12-12 follow-up review).
        cand["merged_source_ids"] = ["cand-dup-x", "cand-dup-y"]
        finding = Verifier().create_finding_from_candidate(
            cand,
            "confirmed",
            "vt-wiring-1",
            verify_attempt_id="att-verify-wiring",
            hunt_attempt_id="att-f",
        )
        self.assertEqual(
            finding["candidate_refs"],
            ["cand-pipe-01", "cand-dup-x", "cand-dup-y"],
        )
        self.assertEqual(finding["provenance"]["candidates"], finding["candidate_refs"])
        violations = SchemaValidator(load_schema("finding")).validate(finding)
        self.assertEqual(violations, [], f"derived finding violates schema: {violations[:3]}")


if __name__ == "__main__":
    unittest.main()
