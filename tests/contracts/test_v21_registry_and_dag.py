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
        self.assertEqual(stats["event_count"], 15)
        self.assertLessEqual(stats["event_count"], 16)
        self.assertEqual(stats["state_count"], 11)
        self.assertEqual(stats["transition_count"], 20)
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

    def test_m0_upgraded_packages_have_zero_dag_or_sqlite_violations(self):
        # Contracts, snapshot, inventory, ledger, analysis must already be clean after M0!
        violations = check_architecture_dag(
            packages={"contracts", "snapshot", "inventory", "ledger", "analysis"}
        )
        self.assertEqual(violations, [], f"Unexpected violations: {[str(v) for v in violations]}")


if __name__ == "__main__":
    unittest.main()
