"""Contract-alignment tests: ledger-bound CLI commands refuse a run directory
without a valid dossier (no events.db) with the standard INVALID_INPUT
envelope (exit 2) — and never create events.db (`SWR21-017`)."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_PY = REPO_ROOT / "skill" / "scripts" / "audit.py"


def run_cli(args, stdin_text=None):
    return subprocess.run(
        [sys.executable, "-I", str(AUDIT_PY)] + args,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=120,
    )


def parse_envelope(proc):
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    assert len(lines) == 1, f"expected exactly one envelope line, got: {proc.stdout!r}\nstderr={proc.stderr!r}"
    return json.loads(lines[0])


# All ledger-bound commands from the 12-command V2.1 CLI surface
LEDGER_BOUND_COMMANDS = [
    ("status", ["status"], None),
    ("next", ["next"], None),
    ("pause", ["pause"], None),
    ("resume", ["resume"], None),
    ("finalize", ["finalize"], None),
    ("run", ["run"], None),
    ("submit", ["submit", "--attempt", "att-1", "-"], "{}"),
]


def seed_run(run_dir: Path, state: str = "ready") -> str:
    from auditkit.ledger.budget import BudgetLedger
    from auditkit.ledger.db import get_db_connection, init_database

    run_dir.mkdir(parents=True, exist_ok=True)
    init_database(run_dir / "events.db")
    conn = get_db_connection(run_dir / "events.db")
    run_id = "run-" + run_dir.name
    conn.execute(
        """
        INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at)
        VALUES (?, 'snp-01', ?, '2.1', '2.1.0', '2.1.0', 'cfg', 4, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
        """,
        (run_id, state),
    )
    BudgetLedger(conn).init_three_buckets(run_id, bucket_1_hunt=5, bucket_2_verify=5, bucket_3_escalate=0)
    conn.commit()
    conn.close()
    return run_id


class TestMissingRunDirInvalidInput(unittest.TestCase):

    def test_nonexistent_run_dir_invalid_input_no_files_created(self):
        for subcommand, argv, stdin_text in LEDGER_BOUND_COMMANDS:
            with self.subTest(subcommand=subcommand):
                tmp = tempfile.mkdtemp(prefix="missing-rundir-")
                try:
                    run_dir = Path(tmp) / "run_absent"
                    self.assertFalse(run_dir.exists())

                    proc = run_cli(argv + ["--run-dir", str(run_dir)], stdin_text=stdin_text)

                    self.assertEqual(proc.returncode, 2, f"{subcommand}: {proc.stdout} {proc.stderr}")
                    env = parse_envelope(proc)
                    self.assertFalse(env["ok"])
                    self.assertNotIn("value", env)
                    err = env["error"]
                    self.assertEqual(err["code"], "INVALID_INPUT")
                    self.assertFalse(err["retryable"])
                    self.assertIn("run_dir", err["details"])
                    self.assertEqual(err["details"]["run_dir"], str(run_dir))
                    self.assertIn("events_db", err["details"])
                    self.assertFalse(run_dir.exists())
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)

    def test_empty_existing_run_dir_stays_empty(self):
        for subcommand, argv, stdin_text in LEDGER_BOUND_COMMANDS:
            with self.subTest(subcommand=subcommand):
                tmp = tempfile.mkdtemp(prefix="empty-rundir-")
                try:
                    run_dir = Path(tmp) / "run_empty"
                    run_dir.mkdir()
                    self.assertEqual(list(run_dir.iterdir()), [])

                    proc = run_cli(argv + ["--run-dir", str(run_dir)], stdin_text=stdin_text)

                    self.assertEqual(proc.returncode, 2, f"{subcommand}: {proc.stdout} {proc.stderr}")
                    env = parse_envelope(proc)
                    self.assertEqual(env["error"]["code"], "INVALID_INPUT")
                    self.assertEqual(list(run_dir.iterdir()), [])
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)


class TestMCPRunDirPrecheck(unittest.TestCase):

    def test_mcp_nonexistent_run_dir_refuses_to_start(self):
        tmp = tempfile.mkdtemp(prefix="mcp-rundir-")
        try:
            run_dir = Path(tmp) / "run_absent"
            request = json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "status", "arguments": {}},
            })
            proc = run_cli(["mcp", "--run-dir", str(run_dir)], stdin_text=request)

            self.assertEqual(proc.returncode, 2, proc.stdout)
            env = parse_envelope(proc)
            self.assertFalse(env["ok"])
            self.assertEqual(env["error"]["code"], "INVALID_INPUT")
            self.assertEqual(env["error"]["details"]["run_dir"], str(run_dir))
            self.assertNotIn("jsonrpc", proc.stdout)
            self.assertFalse(run_dir.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestValidRunDirStillWorks(unittest.TestCase):

    def test_status_on_seeded_dossier_exits_zero(self):
        tmp = tempfile.mkdtemp(prefix="valid-rundir-")
        try:
            run_dir = Path(tmp) / "run_ok"
            seed_run(run_dir, state="ready")
            proc = run_cli(["status", "--run-dir", str(run_dir)])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            env = parse_envelope(proc)
            self.assertTrue(env["ok"])
            self.assertEqual(env["value"]["run_id"], "run-" + run_dir.name)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_mcp_on_seeded_dossier_starts_and_serves(self):
        tmp = tempfile.mkdtemp(prefix="valid-mcp-rundir-")
        try:
            run_dir = Path(tmp) / "run_ok"
            seed_run(run_dir, state="ready")
            request = json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "status", "arguments": {}},
            })
            proc = run_cli(["mcp", "--run-dir", str(run_dir)], stdin_text=request)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            reply = json.loads(proc.stdout.strip().splitlines()[0])
            self.assertEqual(reply["jsonrpc"], "2.0")
            self.assertNotIn("error", reply)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
