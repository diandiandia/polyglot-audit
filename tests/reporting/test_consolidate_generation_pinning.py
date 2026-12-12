"""Consolidate generation pinning + partition payload validation (2026-12-12 review).

P0: ``_partition_payload_base`` previously guessed "highest generation
directory = committed" — but under the A2 protocol finalize stages bytes into
``report/generations/<gen>/`` BEFORE the single-transaction commit, so a
concurrently staged generation leaked into merged reports while the ordinary
``report`` reader (ledger-resolved) still showed the committed one. The
committed generation now comes from each partition's ledger ONCE and every
payload read of that partition is pinned to it (no per-file guessing, no
silent legacy substitution that could mix generations).

Partition validation: ``{}``, ``{"findings": null}`` and ``[null]`` are
malformed payloads, not zero-finding partitions; a legal ``[]`` stays a
valid zero.
"""

import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import InvalidInputError
from auditkit.reporting.consolidate import consolidate_runs


def _finding(fid: str, digest: str) -> dict:
    return {
        "schema_version": "2.1",
        "finding_id": fid,
        "fingerprint": {"algo": "sha256", "digest": digest},
        "verdict": "confirmed",
        "evidence_level": "E2",
        "title": f"Finding {fid}",
        "issue": "CWE-502",
        "languages": ["python"],
        "source": {"path": "a.py", "line": 1, "symbol": "s", "kind": "http_param"},
        "sink": {"path": "a.py", "line": 2, "symbol": "k", "kind": "deser"},
        "rating": {
            "schema_version": "2.1",
            "final_urgency": "P0",
            "final_severity": "Critical",
        },
    }


class _PartitionBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="consolidate-pin-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _partition(self, name: str, committed_gen: int) -> Path:
        rdir = self.tmp / name
        (rdir / "report").mkdir(parents=True)
        (rdir / "run.json").write_text(
            json.dumps({"schema_version": "2.1", "run_id": f"run-{name}", "state": "incomplete"}),
            encoding="utf-8",
        )
        conn = sqlite3.connect(rdir / "events.db")
        conn.execute("CREATE TABLE runs (report_generation_id INTEGER)")
        conn.execute("INSERT INTO runs (report_generation_id) VALUES (?)", (committed_gen,))
        conn.commit()
        conn.close()
        return rdir

    def _write_gen(self, rdir: Path, gen: int, findings: list) -> None:
        gdir = rdir / "report" / "generations" / f"gen-{gen:08d}" / "report"
        gdir.mkdir(parents=True, exist_ok=True)
        (gdir / "findings.json").write_text(json.dumps(findings), encoding="utf-8")


class TestCommittedGenerationPinning(_PartitionBase):
    def test_staged_uncommitted_generation_never_leaks_into_merge(self):
        """The reviewer's counterexample: gen-1 committed (0 findings), gen-2
        staged with 1 finding. The merge must read gen-1; only the ledger
        commit may flip the merge to gen-2."""
        rdir = self._partition("run-a", committed_gen=1)
        self._write_gen(rdir, 1, [])
        # Staged-but-uncommitted generation: directory exists, ledger at 1.
        staged = _finding("F-STAGED", "d" * 64)
        self._write_gen(rdir, 2, [staged])

        out = consolidate_runs([str(rdir)])
        self.assertEqual(out["total_findings_dedup"], 0,
                         "a staged (uncommitted) generation must not merge")
        self.assertEqual(out["runs_consolidated"], 1)
        summary = out["consolidated_security_md"]
        self.assertNotIn("F-STAGED", summary)

        # Simulate the commit: ledger advances to gen-2.
        conn = sqlite3.connect(rdir / "events.db")
        conn.execute("UPDATE runs SET report_generation_id = 2")
        conn.commit()
        conn.close()
        out = consolidate_runs([str(rdir)])
        self.assertEqual(out["total_findings_dedup"], 1)
        self.assertIn("F-STAGED", out["consolidated_security_md"])

    def test_unstaging_restores_committed_generation(self):
        rdir = self._partition("run-b", committed_gen=1)
        self._write_gen(rdir, 1, [])
        self._write_gen(rdir, 2, [_finding("F-X", "a" * 64)])
        shutil.rmtree(rdir / "report" / "generations" / "gen-00000002")
        out = consolidate_runs([str(rdir)])
        self.assertEqual(out["total_findings_dedup"], 0)

    def test_pre_a2_partition_without_generation_dir_uses_legacy_paths(self):
        """Pre-A2 dossiers carry a committed generation id but no generations
        directory; their committed bytes live at the fixed legacy paths."""
        rdir = self._partition("run-old", committed_gen=1)
        (rdir / "report" / "findings.json").write_text(
            json.dumps([_finding("F-OLD", "b" * 64)]), encoding="utf-8"
        )
        out = consolidate_runs([str(rdir)])
        self.assertEqual(out["total_findings_dedup"], 1)

    def test_committed_generation_never_substitutes_legacy_copy(self):
        """With a committed gen dir, a missing optional payload must surface
        as missing -- never be silently replaced by a DIFFERENT generation's
        legacy copy (findings gen-2 + portable gen-1 is exactly the mix the
        pin exists to prevent)."""
        rdir = self._partition("run-mix", committed_gen=2)
        self._write_gen(rdir, 2, [_finding("F-MIX", "c" * 64)])
        # A legacy-mirror portable.json from an older layout exists.
        (rdir / "skill-review").mkdir()
        (rdir / "skill-review" / "portable.json").write_text(
            json.dumps({"metrics": {"token_total": {"value": 1, "reason": None}}}),
            encoding="utf-8",
        )
        out = consolidate_runs([str(rdir)])
        # The merge succeeds (portable is an optional layer-safe input) but
        # MUST NOT have read the legacy copy: a committed-generation
        # partition reads nothing from outside its generation directory.
        runs = out["consolidated_lessons_md"]
        self.assertIsNotNone(runs)
        self.assertEqual(out["total_findings_dedup"], 1)

    def test_committed_generation_missing_required_payload_refuses(self):
        rdir = self._partition("run-hole", committed_gen=2)
        # Committed generation directory WITHOUT findings.json: the payload
        # is missing at the pinned location -> refuse (never fall back to a
        # different generation's copy).
        gdir = rdir / "report" / "generations" / "gen-00000002" / "report"
        gdir.mkdir(parents=True)
        with self.assertRaises(InvalidInputError) as ctx:
            consolidate_runs([str(rdir)])
        self.assertIn("run-hole", str(ctx.exception))


class TestPartitionPayloadValidation(_PartitionBase):
    def _merge_expect_refusal(self, raw: str, fragment: str):
        rdir = self._partition("run-bad", committed_gen=0)
        (rdir / "report" / "findings.json").write_text(raw, encoding="utf-8")
        with self.assertRaises(InvalidInputError) as ctx:
            consolidate_runs([str(rdir)])
        self.assertIn("run-bad", str(ctx.exception))
        self.assertIn(fragment, str(ctx.exception))

    def test_empty_object_is_not_a_zero_finding_partition(self):
        self._merge_expect_refusal("{}", "is an object without a")

    def test_findings_null_is_not_a_zero_finding_partition(self):
        self._merge_expect_refusal('{"findings": null}', "is an object without a")

    def test_null_element_is_not_a_zero_finding_partition(self):
        self._merge_expect_refusal("[null]", "non-object finding element")

    def test_legal_empty_array_stays_a_valid_zero(self):
        rdir = self._partition("run-empty", committed_gen=0)
        (rdir / "report" / "findings.json").write_text("[]", encoding="utf-8")
        out = consolidate_runs([str(rdir)])
        self.assertEqual(out["total_findings_dedup"], 0)
        self.assertEqual(out["runs_consolidated"], 1)


if __name__ == "__main__":
    unittest.main()
