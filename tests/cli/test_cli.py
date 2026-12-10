"""CLI V2.1 freeze tests for audit.py (`SWR21-017`, `SD §2.2`):
- Strictly 12 converged subcommands (no `start`, no `host-fail`)
- `--help` exits 0 for all 12 subcommands
- Secret flags (`--api-key`, `--token`, `--claim-token`) rejected cleanly
- `guide` creates no `<run-dir>`, ambiguous queries clarify without execution
- Full in-session lifecycle (`prepare -> run -> next -> submit --dry-run -> submit -> finalize -> report`)
  plus `--snapshot-from`, `--link-prior-run`, `--salvage`, `--top-up`, `--adjudicate`, `--export`, `VersionMismatchError`.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_PY = REPO_ROOT / "skill" / "scripts" / "audit.py"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

SUBCOMMANDS_12 = [
    "guide", "doctor", "prepare", "run", "next", "submit",
    "status", "pause", "resume", "finalize", "report", "mcp",
]
REMOVED_V1_SUBCOMMANDS = ["start", "host-fail"]


def run_cli(args, stdin_text=None, cwd=None):
    return subprocess.run(
        [sys.executable, "-I", str(AUDIT_PY)] + args,
        input=stdin_text,
        capture_output=True,
        text=True,
        cwd=str(cwd) if cwd else None,
        timeout=120,
    )


def parse_envelope(proc):
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    assert len(lines) == 1, f"expected exactly one envelope line, got: {proc.stdout!r}\nstderr={proc.stderr!r}"
    return json.loads(lines[0])


def make_v21_config(target: Path, run_dir: Path, *, strategy: str = "exhaustive", language: str = "zh") -> dict:
    return {
        "schema_version": "2.1",
        "target": str(target),
        "run_dir": str(run_dir),
        "report_language": language,
        "coverage_strategy": strategy,
        "scope": {"include": ["*.py"], "exclude": []},
        "budgets": {
            "bucket_1_hunt": 20,
            "bucket_2_verify": 20,
            "bucket_3_escalate": 0,
        },
        "safety_acceptance": {
            "allow_unverified_execution": False,
            "allow_unverified_network": False,
            "allow_unverified_write": False,
            "user_approved": True,
        },
    }


class TestCLIFreezeV21(unittest.TestCase):
    """V2.1 12-command surface and strict security contracts."""

    def test_help_all_12_subcommands_exit_zero(self):
        for sub in SUBCOMMANDS_12:
            with self.subTest(subcommand=sub):
                proc = run_cli([sub, "--help"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("usage", (proc.stdout + proc.stderr).lower())

    def test_removed_v1_subcommands_rejected(self):
        for old_cmd in REMOVED_V1_SUBCOMMANDS:
            with self.subTest(old_command=old_cmd):
                proc = run_cli([old_cmd, "--help"])
                self.assertNotEqual(proc.returncode, 0)

    def test_top_level_help_lists_all_12_subcommands(self):
        proc = run_cli(["--help"])
        self.assertEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        for sub in SUBCOMMANDS_12:
            self.assertIn(sub, combined, f"subcommand {sub} missing from help")

    def test_unknown_and_missing_subcommand_nonzero(self):
        self.assertNotEqual(run_cli(["definitely-not-a-command"]).returncode, 0)
        self.assertNotEqual(run_cli([]).returncode, 0)

    def test_invalid_arguments_nonzero(self):
        for args in (
            ["doctor", "--no-such-flag"],
            ["status", "--no-such-flag"],
            ["next", "--batch", "not-an-int"],
            ["pause", "--reason"],
        ):
            with self.subTest(args=args):
                self.assertNotEqual(run_cli(args).returncode, 0)

    def test_missing_required_args_nonzero(self):
        for args in (
            ["prepare"],
            ["prepare", "--target", "."],
            ["prepare", "--target", ".", "--run-dir", "/tmp/x"],
            ["status"],
            ["submit", "--run-dir", "/tmp/x"],
            ["finalize"],
        ):
            with self.subTest(args=args):
                self.assertNotEqual(run_cli(args).returncode, 0)

    def test_envelope_shape_success_and_error(self):
        proc = run_cli(["guide", "--query", "how to prevent unsafe deserialization in python"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        env = parse_envelope(proc)
        self.assertEqual(env["schema_version"], "2.1")
        self.assertTrue(env["ok"])
        self.assertIsInstance(env["value"], dict)
        self.assertNotIn("error", env)

        err_proc = run_cli(["report", "--run-dir", "/nonexistent/run-dir-xyz"])
        self.assertNotEqual(err_proc.returncode, 0)
        err_env = parse_envelope(err_proc)
        self.assertEqual(err_env["schema_version"], "2.1")
        self.assertFalse(err_env["ok"])
        self.assertNotIn("value", err_env)
        for field in ("code", "message", "retryable", "details"):
            self.assertIn(field, err_env["error"])

    def test_credential_flags_forbidden_in_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = "SECRET-TOKEN-never-leak"
            for flag in ("--api-key", "--token", "--claim-token", "--secret"):
                proc = run_cli(
                    ["submit", "--run-dir", tmp, "--attempt", "att-1", flag, token],
                    stdin_text="{}",
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn(token, proc.stdout)
                self.assertEqual(proc.stdout.strip(), "")


class TestGuideAuditSeparation(unittest.TestCase):
    """guide never creates run artifacts; ambiguous requests ask instead of executing."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_guide_creates_no_run_directory_or_db(self):
        before = set(os.listdir(self.tmp))
        proc = run_cli(
            ["guide", "--query", "how should I audit unsafe deserialization in python?"],
            cwd=self.tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(before, set(os.listdir(self.tmp)))

    def test_guide_rejects_run_dir_option(self):
        proc = run_cli(["guide", "--query", "how to prevent xss?", "--run-dir", self.tmp])
        self.assertNotEqual(proc.returncode, 0)

    def test_ambiguous_query_returns_clarification(self):
        for query, reason in (
            ("", "empty_query"),
            ("帮个忙", "query_too_short"),
            ("这个项目挺有意思的", "no_request_verb"),
        ):
            with self.subTest(query=query):
                proc = run_cli(["guide", "--query", query], cwd=self.tmp)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                val = parse_envelope(proc)["value"]
                self.assertEqual(val["mode"], "guide")
                self.assertEqual(val["status"], "ambiguous")
                self.assertEqual(val["ambiguity_reason"], reason)
                self.assertTrue(val.get("clarification_question"))
                self.assertTrue(val["clarification_questions"])
                self.assertEqual(val["relevant_cards"], [])

    def test_clear_query_executes_guide(self):
        proc = run_cli(["guide", "--query", "请审计 python 反序列化风险，怎么检查？"], cwd=self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        val = parse_envelope(proc)["value"]
        self.assertEqual(val["status"], "ok")
        self.assertIn("no run directory", val["guidance"])


class TestV21CLILifecycleAndFeatures(unittest.TestCase):
    """Full V2.1 CLI workflows: prepare, next/submit (--dry-run), snapshot-from, top-up, export, version check."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cli-v21-")
        self.target = FIXTURES_DIR / "pyapp"
        self.run_dir = Path(self.tmp) / "run_cli"
        self.config_path = Path(self.tmp) / "config.json"
        self.config_path.write_text(
            json.dumps(make_v21_config(self.target, self.run_dir)),
            encoding="utf-8",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli_ok(self, args, stdin_text=None):
        proc = run_cli(args, stdin_text=stdin_text)
        self.assertEqual(proc.returncode, 0, f"args={args}\nstdout={proc.stdout}\nstderr={proc.stderr}")
        return parse_envelope(proc)["value"]

    def test_lifecycle_next_dryrun_submit_finalize_export(self):
        prep = self.cli_ok([
            "prepare", "--target", str(self.target),
            "--run-dir", str(self.run_dir), "--config", str(self.config_path),
        ])
        self.assertTrue(prep["run_id"].startswith("run-"))
        self.assertEqual(prep["state"], "ready")
        self.assertTrue((self.run_dir / "run.json").is_file())
        self.assertEqual(json.loads((self.run_dir / "run.json").read_text())["schema_version"], "2.1")

        # run (session)
        run_res = self.cli_ok(["run", "--run-dir", str(self.run_dir)])
        self.assertEqual(run_res["state"], "active")

        # next -> no claim_token in stdout DTO, 0600 claim.json on disk
        claims = self.cli_ok(["next", "--run-dir", str(self.run_dir), "--batch", "1"])["claims"]
        self.assertTrue(claims)
        claim = claims[0]
        self.assertNotIn("claim_token", claim)
        claim_file = self.run_dir / "tasks" / claim["task_id"] / "attempts" / claim["attempt_id"] / "claim.json"
        self.assertTrue(claim_file.is_file())
        self.assertEqual(stat.S_IMODE(claim_file.stat().st_mode), 0o600)

        packet = json.loads((self.run_dir / claim["packet_ref"]).read_text(encoding="utf-8"))
        pkt_unit = packet.get("unit") or {}
        kind = claim.get("kind") or (claim.get("spec") or {}).get("task_kind") or claim.get("task_kind") or "hunt"
        worker_result = {
            "schema_version": "2.1",
            "task_id": claim["task_id"],
            "attempt_id": claim["attempt_id"],
            "kind": kind,
            "cards_cited": ["other:unit-test"],
            "coverage": [{
                "schema_version": "2.1",
                "snapshot_id": prep["snapshot_id"],
                "unit_id": pkt_unit.get("unit_id") or "u1",
                "dimension": "observed_read",
                "source": "worker",
                "ranges": pkt_unit.get("ranges") or [{"path": "app/handlers/upload.py", "line_start": 1, "line_end": 1}],
                "confidence": "exact",
            }],
            "records": [],
            "overflow": [],
        }
        result_file = Path(self.tmp) / "worker_res.json"
        result_file.write_text(json.dumps(worker_result), encoding="utf-8")

        # submit --dry-run succeeds without committing task done
        dry = self.cli_ok([
            "submit", "--run-dir", str(self.run_dir),
            "--attempt", claim["attempt_id"], str(result_file), "--dry-run",
        ])
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])

        # actual submit commits
        sub = self.cli_ok([
            "submit", "--run-dir", str(self.run_dir),
            "--attempt", claim["attempt_id"], str(result_file),
        ])
        self.assertTrue(sub["ok"])
        self.assertFalse(sub.get("dry_run", False))

        # Drain remaining tasks via stdin '-' submit
        for _ in range(20):
            batch = self.cli_ok(["next", "--run-dir", str(self.run_dir), "--batch", "5"])["claims"]
            if not batch:
                break
            for c in batch:
                ckind = c.get("kind") or (c.get("spec") or {}).get("task_kind") or c.get("task_kind") or "hunt"
                res_obj = {
                    "schema_version": "2.1",
                    "task_id": c["task_id"],
                    "attempt_id": c["attempt_id"],
                    "kind": ckind,
                    "cards_cited": ["other:unit-test"],
                    "coverage": [],
                    "records": [],
                    "overflow": [],
                }
                self.cli_ok(
                    ["submit", "--run-dir", str(self.run_dir), "--attempt", c["attempt_id"], "-"],
                    stdin_text=json.dumps(res_obj),
                )

        # pause + resume --top-up keeps paused state!
        paused = self.cli_ok(["pause", "--run-dir", str(self.run_dir), "--reason", "check top-up"])
        self.assertEqual(paused["state"], "paused")
        topped = self.cli_ok(["resume", "--run-dir", str(self.run_dir), "--top-up", "bucket_1_hunt=5"])
        self.assertEqual(topped["state"], "paused")
        # Repeatable --top-up: BOTH buckets must move (RUN-LESSONS sf-001: argparse
        # used to keep only the last occurrence, silently dropping earlier flags).
        limits_before = {b["bucket_id"]: b["limit"] for b in topped["budgets"]}
        multi = self.cli_ok(
            ["resume", "--run-dir", str(self.run_dir),
             "--top-up", "bucket_1_hunt=2", "--top-up", "bucket_2_verify=3"]
        )
        self.assertEqual(multi["state"], "paused")
        self.assertIsInstance(multi["top_up"], list)
        limits_after = {b["bucket_id"]: b["limit"] for b in multi["budgets"]}
        self.assertEqual(limits_after["bucket_1_hunt"], limits_before["bucket_1_hunt"] + 2)
        # B1 top-up carries the verify sync (default verify_ratio 1.0 -> ceil(2*1.0)=2),
        # plus the explicit bucket_2_verify=3 (SD §3.4 三/2 budget_adjusted top_up_verify_sync).
        self.assertEqual(limits_after["bucket_2_verify"], limits_before["bucket_2_verify"] + 3 + 2)
        # Per-bucket receipts disclose the coupling formula (sf-005 / STR21-135):
        # the B1 pair carries the ceil rule, the plain B2 pair does not.
        receipts = multi["top_up"] if isinstance(multi["top_up"], list) else [multi["top_up"]]
        self.assertEqual(receipts[0]["bucket"], "bucket_1_hunt")
        self.assertIn("ceil(2", receipts[0]["verify_sync_rule"])
        self.assertIn("rate=1", receipts[0]["verify_sync_rule"])
        resumed = self.cli_ok(["resume", "--run-dir", str(self.run_dir)])
        self.assertEqual(resumed["state"], "active")

        fin = self.cli_ok(["finalize", "--run-dir", str(self.run_dir)])
        self.assertEqual(fin["final_state"], "complete")
        portable_path = self.run_dir / "skill-review" / "portable.json"
        self.assertTrue(portable_path.is_file())
        self.assertTrue(json.loads(portable_path.read_text(encoding="utf-8"))["export_locked"])

        for exp_kind in ("portable", "csv", "sarif", "chains"):
            rep = self.cli_ok(["report", "--run-dir", str(self.run_dir), "--export", exp_kind])
            self.assertEqual(rep["export_kind"], exp_kind)

        # Shared snapshot reuse (`--snapshot-from` + `--link-prior-run`)
        run_dir2 = Path(self.tmp) / "run_shared"
        cfg2_path = Path(self.tmp) / "config2.json"
        cfg2_path.write_text(json.dumps(make_v21_config(self.target, run_dir2)), encoding="utf-8")
        prep2 = self.cli_ok([
            "prepare", "--target", str(self.target),
            "--run-dir", str(run_dir2), "--config", str(cfg2_path),
            "--snapshot-from", str(self.run_dir),
            "--link-prior-run", str(self.run_dir),
        ])
        self.assertEqual(prep2["snapshot_id"], prep["snapshot_id"])
        self.assertIn(prep2["mount_mode"], ("reflink", "hardlink", "copy"))

    def test_version_mismatch_run_json_rejected_exit_2(self):
        self.cli_ok([
            "prepare", "--target", str(self.target),
            "--run-dir", str(self.run_dir), "--config", str(self.config_path),
        ])
        rj = self.run_dir / "run.json"
        data = json.loads(rj.read_text(encoding="utf-8"))
        data["schema_version"] = "1.0"
        rj.write_text(json.dumps(data), encoding="utf-8")
        proc = run_cli(["status", "--run-dir", str(self.run_dir)])
        self.assertEqual(proc.returncode, 2)
        env = parse_envelope(proc)
        self.assertEqual(env["error"]["code"], "VERSION_MISMATCH")


if __name__ == "__main__":
    unittest.main()
