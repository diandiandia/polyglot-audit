"""Mechanical guards against code-ahead-of-design drift (nine-question audit
Q5-2 remediation batch, 2026-12-10; RUN-LESSONS sf-009 follow-ups).

Guard 1 -- schema-key/doc crosscheck: every key of the two operator-visible
authoritative schemas (`run_config`, `worker_result` incl. `$defs`) must be
tracked in ``SCHEMA_KEY_DOC_MANIFEST`` and the key (or its CLI kebab spelling)
must literally appear in every design document pinned for it.  A NEW schema
key that is not yet in the manifest fails CI with instructions, so "the
schema grew but no design layer was written back" (the ``packet_max_chars``
incident) cannot recur silently.

Guard 2 -- proposition E (clause-symbol existence): every code-shaped symbol
cited inside an STR clause of ``swr_str_traceability_v2_1.json`` must exist in
the skill source under ``skill/scripts``.  Test requirements may only name
functions, fields, flags and states that actually exist -- STR21-037's old
"直接阻断" half-clause stayed EVIDENCED against code that no longer satisfied
it because nothing checked clause text against code.
"""

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESIGN_DIR = REPO_ROOT / "docs" / "design"
SCHEMA_DIR = REPO_ROOT / "skill" / "schemas"
SKILL_SRC_ROOT = REPO_ROOT / "skill" / "scripts"

# key -> design documents (docs/design/*.md) that must name the key.
# Add a new authoritative schema key here IN THE SAME BATCH that introduces
# it, pinning every design doc that documents its behavior.
SCHEMA_KEY_DOC_MANIFEST = {
    "run_config.schema.json": {
        "schema_version": ["SOFTWARE_DESIGN_V2_1.md"],
        "target": ["SOFTWARE_DESIGN_V2_1.md"],
        "run_dir": ["SOFTWARE_DESIGN_V2_1.md"],
        "coverage_strategy": ["SYSTEM_DESIGN_V2_1.md"],
        "scope": ["SYSTEM_DESIGN_V2_1.md"],
        "budgets": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "safety_acceptance": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "report_language": ["SYSTEM_DESIGN_V2_1.md"],
        "host_adapter": ["SYSTEM_DESIGN_V2_1.md"],
        "context_window_tokens": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "packet_max_chars": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "concurrency_probe_max": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "packet_continuation_budget_chars": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "packet_continuation_max_depth": ["SYSTEM_DESIGN_V2_1.md"],
        "continuation_cost_multiplier": ["SYSTEM_DESIGN_V2_1.md"],
        "max_continuation_per_unit": ["SYSTEM_DESIGN_V2_1.md"],
        "enable_s4": ["SYSTEM_DESIGN_V2_1.md"],
        "second_opinion_mode": ["SYSTEM_DESIGN_V2_1.md"],
        "verify_max_files": ["SYSTEM_DESIGN_V2_1.md"],
        "verify_max_hops": ["SOFTWARE_DESIGN_V2_1.md"],
        "snapshot_from": ["SOFTWARE_DESIGN_V2_1.md"],
        "link_prior_run": ["SOFTWARE_DESIGN_V2_1.md"],
        "framework_packs": ["SOFTWARE_DESIGN_V2_1.md"],
    },
    "worker_result.schema.json": {
        "schema_version": ["SOFTWARE_DESIGN_V2_1.md"],
        "task_id": ["SOFTWARE_DESIGN_V2_1.md"],
        "attempt_id": ["SOFTWARE_DESIGN_V2_1.md"],
        "kind": ["SOFTWARE_DESIGN_V2_1.md"],
        "records": ["SYSTEM_DESIGN_V2_1.md"],
        "coverage": ["SYSTEM_DESIGN_V2_1.md"],
        "cards_cited": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "skipped_ranges": ["SYSTEM_DESIGN_V2_1.md"],
        "unexamined_categories": ["SYSTEM_DESIGN_V2_1.md"],
        "overflow": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "usage": ["SOFTWARE_DESIGN_V2_1.md"],
        "validation_log": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.overflow_item.dimension": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.overflow_item.estimated_count": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.overflow_item.reason": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.overflow_item.disposition": ["SYSTEM_DESIGN_V2_1.md", "SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.cost_usd": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.context_window_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.max_output_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.model": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.cache_read_input_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.cache_creation_input_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.subagent_spawned": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.subagent_completed": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.subagent_failed": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.input_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.output_tokens": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.dimension": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.unit": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.source": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.reason": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.value": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.attempt_id": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.availability": ["SOFTWARE_DESIGN_V2_1.md"],
        "$defs.usage.schema_version": ["SOFTWARE_DESIGN_V2_1.md"],
    },
}

# Clause tokens that are protocol/enum vocabulary documented in the design
# docs rather than code symbols, or that match trivially everywhere.  Kept
# minimal and reviewed; a token here must be explainable in one line.
CLAUSE_TOKEN_EXEMPTIONS = {
    "task_kind",  # schema field name spelled in clauses; appears only as kind checks
}


def _kebab(name: str) -> str:
    return name.replace("_", "-")


class TestSchemaKeyDocCrosscheck(unittest.TestCase):
    def _load(self, name):
        return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))

    def test_manifest_tracks_exactly_the_authoritative_keys(self):
        rc = self._load("run_config.schema.json")
        wr = self._load("worker_result.schema.json")
        expected = set(rc.get("properties", {}))
        expected |= set(wr.get("properties", {}))
        expected |= {"$defs.overflow_item." + k for k in wr.get("$defs", {}).get("overflow_item", {}).get("properties", {})}
        expected |= {"$defs.usage." + k for k in wr.get("$defs", {}).get("usage", {}).get("properties", {})}
        tracked = set(SCHEMA_KEY_DOC_MANIFEST["run_config.schema.json"])
        tracked |= set(SCHEMA_KEY_DOC_MANIFEST["worker_result.schema.json"])
        self.assertEqual(
            tracked, expected,
            "SCHEMA_KEY_DOC_MANIFEST is stale.\n"
            f"  untracked (new) keys: {sorted(expected - tracked)}\n"
            f"  removed keys: {sorted(tracked - expected)}\n"
            "  -> add the key to the manifest pinning the design docs that document it, "
            "or update the manifest after removing the key from the schema.",
        )

    def test_every_tracked_key_appears_in_its_pinned_docs(self):
        for schema_name, key_map in SCHEMA_KEY_DOC_MANIFEST.items():
            for key, docs in key_map.items():
                self.assertTrue(docs, f"{schema_name}:{key} pins no design doc")
                for doc in docs:
                    text = (DESIGN_DIR / doc).read_text(encoding="utf-8")
                    leaf = key.rsplit(".", 1)[-1]
                    self.assertTrue(
                        leaf in text or _kebab(leaf) in text,
                        f"schema key '{key}' ({schema_name}) not found in design doc {doc} -- "
                        "write the mechanism back into the design baseline before shipping the schema key",
                    )


class TestClauseSymbolsExistInCode(unittest.TestCase):
    """Proposition E: STR clause code symbols must exist in skill source."""

    TOKEN_RE = re.compile(r"-{0,2}[A-Za-z_][A-Za-z0-9_]*(?:\(\))?")

    def setUp(self):
        # One read of the whole skill source; substring search over the blob.
        blobs = []
        for p in SKILL_SRC_ROOT.rglob("*.py"):
            blobs.append(p.read_text(encoding="utf-8", errors="replace"))
        self.source_blob = "\n".join(blobs)
        self.trace = json.loads(
            (DESIGN_DIR / "swr_str_traceability_v2_1.json").read_text(encoding="utf-8")
        )

    def _clause_tokens(self, clause: str):
        """Backticked tokens that look like code symbols (identifier-shaped)."""
        tokens = set()
        for quoted in re.findall(r"`([^`]+)`", clause):
            for m in self.TOKEN_RE.finditer(quoted):
                tok = m.group(0).rstrip("()").lstrip("-")
                if len(tok) >= 4 and tok not in CLAUSE_TOKEN_EXEMPTIONS:
                    tokens.add(tok)
        return tokens

    def test_every_clause_symbol_exists_in_skill_source(self):
        offenders = []
        for entry in self.trace["strs"]:
            for tok in sorted(self._clause_tokens(entry.get("clause", ""))):
                if tok not in self.source_blob:
                    offenders.append(f"{entry['str']}: `{tok}`")
        self.assertEqual(
            offenders, [],
            "STR clauses cite symbols that do not exist in skill/scripts -- "
            "the clause drifted from code (rewrite the clause, or restore/remove the code). "
            "Non-code vocabulary goes in CLAUSE_TOKEN_EXEMPTIONS with a reason:\n  "
            + "\n  ".join(offenders),
        )


if __name__ == "__main__":
    unittest.main()
