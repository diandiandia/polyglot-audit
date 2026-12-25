"""SQLite WAL single-connection owner, schema DDL, and version compatibility checks (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §7, §8 and SWR21-010, SWR21-017:
- Exclusively holds SQLite connections inside `ledger/` (enforced by AST DAG guard).
- Sets WAL mode, synchronous=FULL, foreign_keys=ON, busy_timeout=5000ms.
- `Ledger.transact(fn)` wraps all writes in `BEGIN IMMEDIATE` with bounded busy retry.
- Strict fail-closed version checking (`VersionMismatchError`, exit code 2); silent migration forbidden.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

from auditkit import __version__ as SKILL_VERSION
from auditkit.contracts.errors import LedgerCorruptError, VersionMismatchError

SUPPORTED_SCHEMA_VERSIONS = {"2.1"}
SUPPORTED_KNOWLEDGE_VERSION_MAJOR = "2"
DEFAULT_BUSY_TIMEOUT_MS = 5000

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    state TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    skill_version TEXT NOT NULL,
    knowledge_version TEXT NOT NULL,
    coverage_strategy TEXT NOT NULL DEFAULT 'exhaustive',
    enable_s4 INTEGER NOT NULL DEFAULT 0,
    salvaged_from_corrupt INTEGER NOT NULL DEFAULT 0,
    report_generation_id INTEGER NOT NULL DEFAULT 0,
    config_ref TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    revision INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_version TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    UNIQUE(run_id, revision)
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    task_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    bucket_id TEXT NOT NULL DEFAULT 'bucket_1_hunt',
    state TEXT NOT NULL,
    priority REAL NOT NULL DEFAULT 10.0,
    generation INTEGER NOT NULL DEFAULT 0,
    spec_digest TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    UNIQUE(run_id, task_key)
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    generation INTEGER NOT NULL,
    mode TEXT NOT NULL DEFAULT 'driver',
    status TEXT NOT NULL,
    token_digest TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    result_digest TEXT,
    receipt_ref TEXT,
    receipt_json TEXT,
    UNIQUE(task_id, generation)
);

CREATE TABLE IF NOT EXISTS claims (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    token_sha256 TEXT NOT NULL,
    generation INTEGER NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_dimensions (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    dimension TEXT NOT NULL,
    mode TEXT NOT NULL,
    limit_val INTEGER NOT NULL,
    settled INTEGER NOT NULL DEFAULT 0,
    reserved INTEGER NOT NULL DEFAULT 0,
    unit TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(run_id, dimension)
);

CREATE TABLE IF NOT EXISTS reservations (
    attempt_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    dimension TEXT NOT NULL,
    reserved_val INTEGER NOT NULL,
    settled_val INTEGER,
    state TEXT NOT NULL,
    PRIMARY KEY(attempt_id, dimension)
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    kind TEXT NOT NULL,
    layer TEXT NOT NULL DEFAULT 'B1',
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    report_generation_id INTEGER NOT NULL DEFAULT 0,
    generation TEXT NOT NULL DEFAULT '0',
    UNIQUE(run_id, relative_path, report_generation_id)
);

CREATE TABLE IF NOT EXISTS usage_records (
    attempt_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    dimension TEXT NOT NULL,
    availability TEXT NOT NULL,
    value INTEGER,
    input_tokens INTEGER,
    output_tokens INTEGER,
    unit TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT,
    schema_version TEXT NOT NULL DEFAULT '2.1',
    recorded_at TEXT NOT NULL,
    PRIMARY KEY(attempt_id, dimension)
);

CREATE TABLE IF NOT EXISTS coverage_intervals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    snapshot_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    path TEXT NOT NULL,
    dimension TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    attempt_id TEXT,
    source TEXT NOT NULL,
    confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS units (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    unit_id TEXT NOT NULL,
    unit_json TEXT NOT NULL,
    PRIMARY KEY(run_id, unit_id)
);

CREATE TABLE IF NOT EXISTS findings (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    finding_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    evidence_level TEXT NOT NULL,
    fingerprint_digest TEXT NOT NULL DEFAULT '',
    finding_json TEXT NOT NULL,
    PRIMARY KEY(run_id, finding_id)
);

CREATE TABLE IF NOT EXISTS guards (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    guard_id TEXT NOT NULL,
    guard_json TEXT NOT NULL,
    PRIMARY KEY(run_id, guard_id)
);

CREATE TABLE IF NOT EXISTS half_chains (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    record_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY(run_id, record_id)
);

CREATE TABLE IF NOT EXISTS connections (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    connection_id TEXT NOT NULL,
    frontier_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY(run_id, connection_id)
);

CREATE TABLE IF NOT EXISTS analysis_gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    gap_kind TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gate_results (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    gate_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY(run_id, gate_id, revision)
);

CREATE INDEX IF NOT EXISTS idx_tasks_run_state ON tasks(run_id, state);
CREATE INDEX IF NOT EXISTS idx_usage_run_dim ON usage_records(run_id, dimension);
CREATE INDEX IF NOT EXISTS idx_attempts_task_gen ON attempts(task_id, generation);
CREATE INDEX IF NOT EXISTS idx_events_run_rev ON events(run_id, revision);
CREATE INDEX IF NOT EXISTS idx_artifacts_run_gen ON artifacts(run_id, report_generation_id);
"""


def get_db_connection(db_path: str | Path, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    """Open SQLite WAL connection with synchronous=FULL, foreign_keys=ON, busy_timeout aligned to short lock."""
    conn = sqlite3.connect(
        str(db_path),
        timeout=max(1.0, busy_timeout_ms / 1000.0),
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    try:
        jmode_row = conn.execute("PRAGMA journal_mode = WAL;").fetchone()
        jmode = str(jmode_row[0]).lower() if jmode_row else ""
        if jmode != "wal":
            raise LedgerCorruptError(f"Expected SQLite journal_mode=wal for '{db_path}', got '{jmode}'")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys = ON;")
        fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
        if not fk_row or int(fk_row[0]) != 1:
            raise LedgerCorruptError(f"SQLite foreign_keys enforcement failed to enable for '{db_path}'")
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise LedgerCorruptError(f"Failed to configure SQLite WAL database '{db_path}': {exc}") from exc
    return conn


def get_readonly_connection(db_path: str | Path, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    """Open a strictly read-only SQLite connection (`mode=ro` URI).

    The ledger package owns ALL connections (包间 DAG: no other package may
    import sqlite3 directly, 2026-12-12 review P0 follow-up). Read-only
    dossier readers (e.g. `reporting/consolidate.py` resolving a partition's
    committed generation) use this helper: the handle cannot write, cannot
    create WAL side files, and returns `None`-safe failures to callers that
    treat an unreadable ledger as "no committed generation" rather than
    guessing from directory names.
    """
    from urllib.parse import quote as _url_quote

    uri_path = _url_quote(str(Path(db_path).resolve()), safe="/:")
    conn = sqlite3.connect(
        f"file:{uri_path}?mode=ro",
        uri=True,
        timeout=max(1.0, busy_timeout_ms / 1000.0),
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON;")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
    except sqlite3.DatabaseError:
        conn.close()
        raise
    return conn


def init_database(db_path: str | Path) -> None:
    """Initialize SQLite schema idempotently."""
    conn = get_db_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
    except sqlite3.DatabaseError as exc:
        raise LedgerCorruptError(f"Failed to initialize SQLite database '{db_path}': {exc}") from exc
    finally:
        conn.close()


class Ledger:
    """Sole DB connection holder and BEGIN IMMEDIATE transaction envelope for a Run."""

    def __init__(self, db_path: str | Path, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self.conn = get_db_connection(self.db_path, busy_timeout_ms=busy_timeout_ms)



    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()


def _check_semver_major(version: str, expected_major: str, label: str) -> None:
    major = str(version or "").split(".", 1)[0]
    if major != expected_major:
        raise VersionMismatchError(
            f"Unsupported {label} version '{version}' (expected major '{expected_major}'); "
            "silent migration of active/unfinished runs is forbidden",
            details={"version": version, "expected_major": expected_major, "field": label},
        )


def check_run_json_version_compatibility(run_json_path: str | Path) -> Dict[str, Any]:
    """Read `run.json` metadata and reject unsupported schema/skill/knowledge versions."""
    path = Path(run_json_path)
    if not path.is_file():
        raise LedgerCorruptError(f"Missing run.json metadata file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LedgerCorruptError(f"Corrupt run.json metadata at '{path}': {exc}") from exc

    schema_ver = str(data.get("schema_version") or "")
    skill_ver = str(data.get("skill_version") or "")
    knowledge_ver = str(data.get("knowledge_version") or "")
    if schema_ver not in SUPPORTED_SCHEMA_VERSIONS:
        raise VersionMismatchError(
            f"Unsupported run.json schema_version '{schema_ver}'; supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}",
            details={"schema_version": schema_ver, "path": str(path)},
        )
    skill_major = SKILL_VERSION.split(".", 1)[0]
    _check_semver_major(skill_ver, skill_major, "skill_version")
    _check_semver_major(knowledge_ver, SUPPORTED_KNOWLEDGE_VERSION_MAJOR, "knowledge_version")
    return data


def check_version_compatibility(conn: sqlite3.Connection, run_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Read persisted SQLite `runs` version columns and raise `VersionMismatchError` on unsupported versions."""
    if run_id is not None:
        rows = conn.execute(
            "SELECT run_id, schema_version, skill_version, knowledge_version FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT run_id, schema_version, skill_version, knowledge_version FROM runs"
        ).fetchall()

    if not rows:
        return None

    skill_major = SKILL_VERSION.split(".", 1)[0]
    info: Dict[str, Any] = {}
    for r in rows:
        if r["schema_version"] not in SUPPORTED_SCHEMA_VERSIONS:
            raise VersionMismatchError(
                f"Run '{r['run_id']}' uses unsupported schema_version '{r['schema_version']}'; "
                f"supported versions are {sorted(SUPPORTED_SCHEMA_VERSIONS)}. Silent migration is forbidden",
                details={"run_id": r["run_id"], "schema_version": r["schema_version"]},
            )
        _check_semver_major(r["skill_version"], skill_major, "skill_version")
        _check_semver_major(r["knowledge_version"], SUPPORTED_KNOWLEDGE_VERSION_MAJOR, "knowledge_version")
        info = {
            "run_id": r["run_id"],
            "schema_version": r["schema_version"],
            "skill_version": r["skill_version"],
            "knowledge_version": r["knowledge_version"],
        }
    return info
