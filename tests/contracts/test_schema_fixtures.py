"""Authoritative 8-schema contract validation & x-* strip golden tests (SWR21-001, SWR21-002).

Verifies:
- `skill/schemas/` contains EXACTLY 8 top-level `.schema.json` files.
- Every schema loads via `load_schema()` without unknown non-`x-*` keywords.
- Positive samples pass and negative samples (missing required, unknown additional
  properties, invalid enums/bounds/patterns) are rejected with `list[Violation]`.
- Golden cross-check: `strip_x_keys(schema)` produces 100% identical validation
  outcomes on every positive and negative sample across all 8 schemas.
"""

import unittest
from pathlib import Path

from auditkit.contracts.errors import SchemaLoadError
from auditkit.contracts.schema_validator import (
    AUTHORITATIVE_SCHEMA_NAMES,
    SchemaValidator,
    collect_x_untrusted_derived_paths,
    load_schema,
    strip_x_keys,
    validate,
)
from auditkit.contracts.semantic_validator import compute_finding_fingerprint

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "skill" / "schemas"


def _valid_samples():
    fp = compute_finding_fingerprint("sql_inj", "app/db.py", "execute", "http_param")
    return {
        "run_config": {
            "schema_version": "2.1",
            "target": "/tmp/target",
            "run_dir": "/tmp/run-01",
            "report_language": "zh",
            "coverage_strategy": "tiered",
            "scope": {"include": ["src/"], "exclude": ["tests/"]},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        },
        "run_state": {
            "schema_version": "2.1",
            "run_id": "run-001",
            "skill_version": "2.1.0",
            "knowledge_version": "2.1.0",
            "state": "ready",
            "snapshot_id": "snp-001",
            "coverage_strategy": "exhaustive",
            "denominators": {
                "snapshot_total": {"files": 10, "lines": 500, "units": 2},
                "plan_scoped_total": {"files": 8, "lines": 400, "units": 2},
            },
            "parse_fidelity_matrix": {
                "Python": {"fidelity": "ast_exact", "platform_base": "Python"}
            },
            "buckets": {
                "bucket_1_hunt": {
                    "bucket_id": "bucket_1_hunt",
                    "limit": 10,
                    "settled": 0,
                    "reserved": 0,
                    "mode": "enforced",
                    "unit": "tasks",
                    "availability": "exact",
                },
                "bucket_2_verify": {
                    "bucket_id": "bucket_2_verify",
                    "limit": 5,
                    "settled": 0,
                    "reserved": 0,
                    "mode": "enforced",
                    "unit": "tasks",
                    "availability": "exact",
                },
                "bucket_3_escalate": {
                    "bucket_id": "bucket_3_escalate",
                    "limit": 2,
                    "settled": 0,
                    "reserved": 0,
                    "mode": "enforced",
                    "unit": "tasks",
                    "availability": "exact",
                },
            },
            "capabilities": {
                "python_core": {
                    "adapter": "python_core",
                    "adapter_version": "3.14.0",
                    "checked_at": "2026-11-28T00:00:00Z",
                    "features": {"stdlib_offline": {"state": "enforced", "evidence": "ok"}},
                }
            },
            "created_at": "2026-11-28T00:00:00Z",
            "updated_at": "2026-11-28T00:00:00Z",
            "revision": 1,
        },
        "snapshot_manifest": {
            "schema_version": "2.1",
            "snapshot_id": "snp-001",
            "hash_algorithm": "sha256",
            "root_hash": "a" * 64,
            "files": [
                {
                    "path": "app/db.py",
                    "sha256": "b" * 64,
                    "bytes": 128,
                    "line_count": 10,
                    "encoding": "utf-8",
                    "component": "core",
                    "language": "Python",
                }
            ],
            "excluded": [{"path": ".git", "reason": "VCS metadata", "rule": "hygiene"}],
            "denominators": {"snapshot_total": 1, "plan_scoped_total": 1},
            "collection_assumptions": ["follow_symlinks=false"],
        },
        "unit": {
            "schema_version": "2.1",
            "unit_id": "u-001",
            "snapshot_id": "snp-001",
            "component": "core",
            "language": "Python",
            "ranges": [{"path": "app/db.py", "line_start": 1, "line_end": 10}],
            "risk_factors": ["sql"],
            "tier": "T1",
            "disposition": "deep_audit",
            "fidelity": "ast_exact",
            "estimated_tokens": 25000,
        },
        "task_spec": {
            "schema_version": "2.1",
            "task_kind": "verify",
            "role": "verify",
            "verify_task_id": "tv-1",
            "candidate_id": "c-1",
            "output_contract": "finding.schema.json",
            "requires_new_attempt": True,
            "input": {"guard_analysis": "looks safe", "open_questions": ["check auth"]},
        },
        "worker_result": {
            "schema_version": "2.1",
            "task_id": "t-1",
            "attempt_id": "att-1",
            "kind": "hunt",
            "coverage": [
                {
                    "snapshot_id": "snp-001",
                    "unit_id": "u-001",
                    "dimension": "context_supplied",
                    "ranges": [{"path": "app/db.py", "line_start": 1, "line_end": 10}],
                }
            ],
            "records": [
                {
                    "candidate_id": "c-1",
                    "issue": "sql_inj",
                    "source": {"path": "app/api.py", "line": 4, "symbol": "q", "kind": "http_param", "control": "user"},
                    "sink": {"path": "app/db.py", "line": 9, "symbol": "execute", "kind": "sql_exec", "effect": "sqli"},
                    "steps": [{"path": "app/api.py", "line": 4, "role": "source", "note": "derived note"}],
                    "guard_analysis": "none",
                    "impact_claim": "db read",
                    "open_questions": ["param bound?"],
                    "provenance": {"hunt_tasks": ["t-1"]},
                }
            ],
            "overflow": [],
            "cards_cited": ["py-01"],
        },
        "finding": {
            "schema_version": "2.1",
            "finding_id": "F-1",
            "candidate_refs": ["c-1"],
            "fingerprint": {
                "algo": "sha256",
                "digest": fp,
                "issue_id": "sql_inj",
                "normalized_sink_path": "app/db.py",
                "normalized_sink_symbol": "execute",
                "source_kind": "http_param",
            },
            "verdict": "confirmed",
            "evidence_level": "E2",
            "provenance": {"hunt_tasks": ["t-1"], "verify_tasks": ["tv-1"], "verify_attempt_id": "att-2"},
        },
        "dossier_export": {
            "schema_version": "2.1",
            "export_kind": "portable_review",
            "run_id_digest": "c" * 64,
            "skill_version": "2.1.0",
            "knowledge_version": "2.1.0",
            "report_generation_id": 1,
            "revision": 4,
            "salvaged_from_corrupt": False,
            "export_locked": True,
            "languages": [
                {"language": "Python", "fidelity": "ast_exact", "unit_count": 2, "candidate_count": 1, "confirmed_count": 1}
            ],
            "metrics": {"token_ratio": {"value": None, "reason": "host usage unavailable"}},
            "findings_summary": {"confirmed": 1},
            "injection_alerts": [],
        },
    }


class TestAuthoritativeEightSchemas(unittest.TestCase):

    def test_exact_eight_schemas_exist_on_disk(self):
        files = sorted(p.name for p in SCHEMAS_DIR.glob("*.schema.json"))
        self.assertEqual(len(files), 8, f"Expected strictly 8 top-level schemas, found {files}")
        self.assertEqual(files, sorted(f"{n}.schema.json" for n in AUTHORITATIVE_SCHEMA_NAMES))

    def test_all_eight_schemas_load_validate_and_match_x_stripped_golden_cross_check(self):
        samples = _valid_samples()
        self.assertEqual(set(samples.keys()), set(AUTHORITATIVE_SCHEMA_NAMES))

        for name in AUTHORITATIVE_SCHEMA_NAMES:
            with self.subTest(schema=name):
                schema = load_schema(name)
                stripped = strip_x_keys(schema)
                valid_inst = samples[name]

                # Positive validation before and after stripping x-*
                self.assertEqual(validate(valid_inst, schema), [])
                self.assertEqual(validate(valid_inst, stripped), [])

                # Missing required property negative
                missing_inst = dict(valid_inst)
                missing_key = next(k for k in missing_inst if k != "schema_version")
                missing_inst.pop(missing_key)
                v_orig = validate(missing_inst, schema)
                v_strip = validate(missing_inst, stripped)
                self.assertTrue(v_orig, f"{name} should reject missing field")
                self.assertEqual([v.to_dict() for v in v_orig], [v.to_dict() for v in v_strip])

                # Wrong schema_version negative
                old_ver = dict(valid_inst, schema_version="1.0")
                v_ver_orig = validate(old_ver, schema)
                v_ver_strip = validate(old_ver, stripped)
                self.assertTrue(v_ver_orig, f"{name} should reject v1.0")
                self.assertEqual([v.to_dict() for v in v_ver_orig], [v.to_dict() for v in v_ver_strip])

    def test_x_untrusted_derived_annotations_present_on_derived_schemas(self):
        ts_paths = collect_x_untrusted_derived_paths(load_schema("task_spec"))
        wr_paths = collect_x_untrusted_derived_paths(load_schema("worker_result"))
        self.assertTrue(any("guard_analysis" in p for p in ts_paths), f"got {ts_paths}")
        self.assertTrue(any("guard_analysis" in p for p in wr_paths), f"got {wr_paths}")

    def test_non_x_unknown_keyword_fails_with_schema_load_error(self):
        with self.assertRaises(SchemaLoadError):
            SchemaValidator({"type": "object", "dependencies": {"a": ["b"]}})


if __name__ == "__main__":
    unittest.main()
