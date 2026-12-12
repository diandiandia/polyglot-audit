"""CI-grade tests for `skill/registry/{schemas,events,probes}.json` and AST DAG guard."""

import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.dag_guard import check_architecture_dag
from auditkit.contracts.errors import RegistryUnregisteredError
from auditkit.contracts.registry import (
    EXPECTED_STANDARD_EVENTS,
    assert_registered_event,
    assert_registered_probe,
    assert_registered_schema,
    verify_registry_integrity,
)


class TestRegistryAndDagGuard(unittest.TestCase):

    def test_registry_integrity_passes_exact_v21_limits(self):
        stats = verify_registry_integrity(check_code_events=False)
        self.assertEqual(stats["schema_count"], 8)
        self.assertEqual(stats["event_count"], 16)
        self.assertLessEqual(stats["event_count"], 16)
        self.assertEqual(stats["state_count"], 11)
        self.assertEqual(stats["transition_count"], 24)  # 24: +incomplete->active patch-holes edge (SDR21-057)
        self.assertEqual(stats["probe_count"], 3)

        for ev in EXPECTED_STANDARD_EVENTS:
            assert_registered_event(ev)
        assert_registered_schema("finding")
        assert_registered_probe("universal-ctags")

    def test_unregistered_schema_event_or_probe_rejected(self):
        with self.assertRaises(RegistryUnregisteredError):
            assert_registered_schema("rogue_schema")
        with self.assertRaises(RegistryUnregisteredError):
            assert_registered_event("undocumented_event_16")
        with self.assertRaises(RegistryUnregisteredError):
            assert_registered_probe("gcc")

    def test_source_event_literals_are_all_registered(self):
        """SDR21-003: CI scans every literal `append_event(..., "<type>")` in skill/scripts."""
        verify_registry_integrity(check_code_events=True)

    def test_unregistered_source_event_literal_fails_ci(self):
        skill_root = Path(__file__).resolve().parents[2] / "skill"
        tmp = tempfile.mkdtemp(prefix="event-scan-test-")
        try:
            skill_copy = Path(tmp) / "skill"
            for sub in ("schemas", "registry"):
                shutil.copytree(skill_root / sub, skill_copy / sub)
            (skill_copy / "scripts").mkdir()
            (skill_copy / "scripts" / "rogue.py").write_text(
                "store.append_event(run_id, 'rogue_event_16', {})\n", encoding="utf-8"
            )
            verify_registry_integrity(skill_copy, check_code_events=False)
            with self.assertRaises(RegistryUnregisteredError):
                verify_registry_integrity(skill_copy, check_code_events=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_finding_schema_annotations_match_semantic_validator(self):
        """SDR21-004: `x-*` annotations in finding.schema and validator constants are one source of truth."""
        import json

        from auditkit.contracts.semantic_validator import (
            ALLOWED_BLOCKERS,
            ALLOWED_EVIDENCE_TRANSITIONS,
            CLOSED_VERDICT_LEVEL_MATRIX,
        )

        schema_path = Path(__file__).resolve().parents[2] / "skill" / "schemas" / "finding.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        matrix = {k: tuple(v) for k, v in schema["x-verdict-evidence-matrix"].items()}
        self.assertEqual(matrix, CLOSED_VERDICT_LEVEL_MATRIX)
        self.assertEqual(set(schema["properties"]["verdict"]["enum"]), set(CLOSED_VERDICT_LEVEL_MATRIX))
        transitions = {(src, dst) for src, dsts in schema["x-evidence-transitions"].items() for dst in dsts}
        self.assertEqual(transitions, set(ALLOWED_EVIDENCE_TRANSITIONS))
        self.assertEqual(tuple(schema["properties"]["blockers"]["items"]["enum"]), ALLOWED_BLOCKERS)

    def test_dag_guard_blocks_reverse_imports_and_direct_sqlite3(self):
        tmp = tempfile.mkdtemp(prefix="dag-guard-test-")
        try:
            scripts = Path(tmp) / "scripts"
            (scripts / "auditkit" / "inventory").mkdir(parents=True)
            (scripts / "auditkit" / "reporting").mkdir(parents=True)
            (scripts / "auditkit" / "knowledge").mkdir(parents=True)
            (scripts / "auditkit" / "ledger").mkdir(parents=True)

            # Reverse import: inventory -> hosts
            (scripts / "auditkit" / "inventory" / "bad.py").write_text(
                "from auditkit.hosts.probes import Doctor\n", encoding="utf-8"
            )
            # Direct sqlite3 outside ledger: reporting -> sqlite3
            (scripts / "auditkit" / "reporting" / "bad_db.py").write_text(
                "import sqlite3\n", encoding="utf-8"
            )
            # Entrypoint bypass: audit.py -> auditkit.ledger.db
            (scripts / "audit.py").write_text(
                "from auditkit.ledger.db import connect\n", encoding="utf-8"
            )

            violations = check_architecture_dag(scripts)
            rules = {v.rule_id for v in violations}
            self.assertIn("dag_forbidden_import", rules)
            self.assertIn("sqlite_ownership_violation", rules)
            self.assertIn("entrypoint_bypass", rules)
            self.assertGreaterEqual(len(violations), 3)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_all_packages_and_entrypoint_have_zero_dag_or_sqlite_violations(self):
        # Full-repo architectural invariant: every package in auditkit + audit.py must pass DAG & SQLite checks.
        violations = check_architecture_dag()
        self.assertEqual(violations, [], f"Unexpected violations: {[str(v) for v in violations]}")

    def test_schema_registry_defs_match_authoritative_schemas(self):
        import json

        skill_root = Path(__file__).resolve().parents[2] / "skill"
        reg = json.loads((skill_root / "registry" / "schemas.json").read_text(encoding="utf-8"))["schemas"]
        for name, entry in reg.items():
            with self.subTest(schema=name):
                sc = json.loads((skill_root / "schemas" / entry["file"]).read_text(encoding="utf-8"))
                self.assertEqual(
                    set(entry.get("defs", [])),
                    set(sc.get("$defs", {}).keys()),
                    f"registry/schemas.json defs for {name} drifted from schema $defs",
                )


if __name__ == "__main__":
    unittest.main()
