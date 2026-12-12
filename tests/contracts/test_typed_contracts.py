"""Typed-contract alignment tests against the 8 authoritative v2.1 JSON Schemas.

Every TypedDict exported by `auditkit.contracts.types` is bound to its schema or
`$defs` subschema and mechanically verified for zero undeclared keys and zero
missing schema-required keys.
"""

import json
import unittest
from pathlib import Path
from typing import get_args

from auditkit.contracts import types

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "skill" / "schemas"

TYPED_CONTRACT_MAP = [
    ("LineRange", "unit.schema.json", ["$defs", "line_range"]),
    ("Anchor", "task_spec.schema.json", ["$defs", "anchor"]),
    ("StepItem", "worker_result.schema.json", ["$defs", "step"]),
    ("CoverageObservation", "worker_result.schema.json", ["$defs", "coverage_observation"]),
    ("Candidate", "worker_result.schema.json", ["$defs", "candidate"]),
    ("Frontier", "worker_result.schema.json", ["$defs", "frontier"]),
    ("SinkProbe", "worker_result.schema.json", ["$defs", "sink_probe"]),
    ("Connection", "worker_result.schema.json", ["$defs", "connection"]),
    ("Guard", "worker_result.schema.json", ["$defs", "guard"]),
    ("Fingerprint", "finding.schema.json", ["$defs", "fingerprint"]),
    ("ProveRecord", "finding.schema.json", ["$defs", "prove_record"]),
    ("EvidenceTransition", "finding.schema.json", ["$defs", "evidence_transition"]),
    ("Claim", "task_spec.schema.json", ["$defs", "claim"]),
    ("PacketUnit", "task_spec.schema.json", ["$defs", "packet_unit"]),
    ("OutputContract", "task_spec.schema.json", ["$defs", "output_contract"]),
    ("KnowledgeHints", "task_spec.schema.json", ["$defs", "recon_spec", "properties", "knowledge_hints"]),
    ("ReconTaskSpec", "task_spec.schema.json", ["$defs", "recon_spec"]),
    ("HuntTaskSpec", "task_spec.schema.json", ["$defs", "hunt_spec"]),
    ("VerifyTaskSpec", "task_spec.schema.json", ["$defs", "verify_spec"]),
    ("ProveTaskSpec", "task_spec.schema.json", ["$defs", "prove_spec"]),
    ("BudgetBucketState", "run_state.schema.json", ["$defs", "bucket_state"]),
    ("CapabilityFeature", "run_state.schema.json", ["$defs", "capability_feature"]),
    ("CapabilityData", "run_state.schema.json", ["$defs", "capability"]),
    ("GateCheckData", "run_state.schema.json", ["$defs", "gate_check"]),
    ("GateResultData", "run_state.schema.json", ["$defs", "gate_result"]),
    ("ErrorData", "run_state.schema.json", ["$defs", "error"]),
    ("RunScope", "run_config.schema.json", ["$defs", "scope"]),
    ("SafetyAcceptance", "run_config.schema.json", ["$defs", "safety_acceptance"]),
    ("RunConfig", "run_config.schema.json", []),
    ("SnapshotFileEntry", "snapshot_manifest.schema.json", ["$defs", "snapshot_file"]),
    ("SnapshotManifest", "snapshot_manifest.schema.json", []),
    ("Unit", "unit.schema.json", []),
    ("Usage", "worker_result.schema.json", ["$defs", "usage"]),
    ("WorkerResult", "worker_result.schema.json", []),
    ("Finding", "finding.schema.json", []),
    ("RunState", "run_state.schema.json", []),
    ("ChainExport", "dossier_export.schema.json", ["$defs", "chain_export"]),
    ("PortableReview", "dossier_export.schema.json", ["$defs", "portable_review"]),
]


def _load_schema(name: str) -> dict:
    with open(SCHEMAS_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def _resolve_pointer(schema: dict, pointer: list) -> dict:
    node = schema
    for key in pointer:
        node = node[key]
    return node


class TestTypedContractAlignment(unittest.TestCase):
    """Every TypedDict stays key-aligned with its authoritative v2.1 JSON Schema."""

    def test_mapping_table_covers_every_exported_typed_dict(self):
        mapped = {name for name, _schema, _pointer in TYPED_CONTRACT_MAP}
        exported = {
            name
            for name in vars(types)
            if isinstance(getattr(types, name), type)
            and issubclass(getattr(types, name), dict)
            and hasattr(getattr(types, name), "__annotations__")
        }
        self.assertEqual(exported - mapped, set(), f"Missing TypedDicts in map: {sorted(exported - mapped)}")
        self.assertEqual(mapped - exported, set(), f"Non-existent TypedDicts in map: {sorted(mapped - exported)}")

    def test_every_typed_dict_is_total_false(self):
        for name, _schema, _pointer in TYPED_CONTRACT_MAP:
            with self.subTest(typeddict=name):
                cls = getattr(types, name)
                self.assertFalse(cls.__total__, f"{name} must stay total=False")

    def test_keys_align_with_schema_properties_and_required(self):
        for name, schema_name, pointer in TYPED_CONTRACT_MAP:
            with self.subTest(typeddict=name, schema=schema_name):
                cls = getattr(types, name)
                subschema = _resolve_pointer(_load_schema(schema_name), pointer)
                typed_keys = set(cls.__annotations__.keys())
                schema_props = set(subschema.get("properties", {}).keys())
                schema_required = set(subschema.get("required", []))

                undeclared = typed_keys - schema_props
                self.assertEqual(undeclared, set(), f"{name} declares undeclared keys: {sorted(undeclared)}")
                missing = schema_required - typed_keys
                self.assertEqual(missing, set(), f"{name} missing required schema keys: {sorted(missing)}")
                missing_optional = schema_props - typed_keys
                self.assertEqual(
                    missing_optional,
                    set(),
                    f"{name} missing optional schema properties: {sorted(missing_optional)}",
                )

    def test_task_spec_and_dossier_union_branches(self):
        self.assertNotIsInstance(types.TaskSpec, type)
        self.assertEqual(
            set(get_args(types.TaskSpec)),
            {types.ReconTaskSpec, types.HuntTaskSpec, types.VerifyTaskSpec, types.ProveTaskSpec},
        )
        self.assertEqual(
            set(get_args(types.DossierExport)),
            {types.ChainExport, types.PortableReview},
        )


if __name__ == "__main__":
    unittest.main()
