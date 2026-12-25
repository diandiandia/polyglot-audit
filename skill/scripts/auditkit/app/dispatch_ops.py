"""Cohesive driver dispatch, stall-classification, and concurrency-probe helpers (`auditkit.app`).

Extracted from `service.py` to keep `AuditService` focused on orchestration.
Zero third-party dependencies; read-only helpers never mutate run state.
"""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Optional

from auditkit.contracts.errors import InvalidInputError
from auditkit.ledger.budget import (
    BUCKET_1_HUNT,
    BUCKET_2_VERIFY,
    BUCKET_3_ESCALATE,
    BudgetLedger,
)
from auditkit.ledger.db import get_db_connection

PROBE_CACHE_TTL_SECONDS = 3600
# RUN-LESSONS M2: baseline_failed expires quickly so transient outages do not
# pin subsequent driver starts at concurrency 1 for a full hour.
PROBE_BASELINE_FAILED_TTL_SECONDS = 600


def parse_concurrency(value: Any) -> Any:
    """Parse `--concurrency`: a positive int (or digit string) or literal 'auto'."""
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 1:
            raise InvalidInputError(f"--concurrency must be >= 1, got {value}")
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text == "auto":
            return "auto"
        try:
            n = int(text)
        except ValueError:
            raise InvalidInputError(
                f"--concurrency must be an integer or 'auto', got {value!r}"
            ) from None
        if n < 1:
            raise InvalidInputError(f"--concurrency must be >= 1, got {n}")
        return n
    raise InvalidInputError(f"--concurrency must be an integer or 'auto', got {value!r}")


def load_concurrency_probe(
    run_path: Path,
    ttl_seconds: Optional[int] = None,
    *,
    default_ttl: int = PROBE_CACHE_TTL_SECONDS,
    baseline_failed_ttl: int = PROBE_BASELINE_FAILED_TTL_SECONDS,
) -> Optional[Dict[str, Any]]:
    """Fresh (mtime-based) probe summary from `probes/concurrency.json`, else `None`."""
    path = Path(run_path) / "probes" / "concurrency.json"
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not (isinstance(obj, dict) and obj.get("ceiling") is not None):
        return None
    if ttl_seconds is None:
        ttl_seconds = (
            baseline_failed_ttl
            if obj.get("stop_reason") == "baseline_failed"
            else default_ttl
        )
    try:
        age = time.time() - path.stat().st_mtime
        if age > ttl_seconds:
            return None
    except OSError:
        return None
    return obj


def save_concurrency_probe(run_path: Path, summary: Dict[str, Any]) -> None:
    """Persist concurrency probe summary under `probes/concurrency.json`."""
    (Path(run_path) / "probes").mkdir(parents=True, exist_ok=True)
    (Path(run_path) / "probes" / "concurrency.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )


def derive_task_timeout(packet_max_chars: int) -> int:
    """Derive per-task timeout seconds from effective packet budget (`sf-003`)."""
    return max(600, min(3600, 120 + int(packet_max_chars) // 300))


def peek_next_task_kind(conn: Any, run_id: str) -> Optional[str]:
    """Kind of the task the next claim would serve (advisory peek)."""
    row = conn.execute(
        "SELECT kind FROM tasks WHERE run_id = ? AND state IN ('pending', 'failed', 'queued') "
        "ORDER BY priority DESC, task_id ASC LIMIT 1",
        (run_id,),
    ).fetchone()
    return row["kind"] if row else None


def provisional_findings_snapshot(conn: Any, run_id: str) -> Dict[str, Any]:
    """Mid-run finding counts by verdict, BEFORE finalize rating calibration (`L5`)."""
    counts: Dict[str, int] = {"confirmed": 0, "needs_validation": 0, "rejected": 0}
    try:
        for row in conn.execute(
            "SELECT verdict, count(*) AS cnt FROM findings WHERE run_id = ? GROUP BY verdict",
            (run_id,),
        ):
            v = str(row["verdict"])
            if v in counts:
                counts[v] = int(row["cnt"])
    except Exception:  # noqa: BLE001 — advisory projection only
        pass
    counts["basis"] = "ledger adjudication rows; P0-P3 ratings are computed at finalize"
    return counts


def hunt_throttled_starved(
    ledger: BudgetLedger,
    conn: Any,
    run_id: str,
) -> bool:
    """True when backpressure throttle is active and only Hunt work remains queued."""
    if not ledger.is_hunt_throttled(run_id):
        return False
    counts = conn.execute(
        "SELECT kind, count(*) AS cnt FROM tasks WHERE run_id = ? "
        "AND state IN ('pending', 'failed', 'queued') GROUP BY kind",
        (run_id,),
    ).fetchall()
    kind_counts = {row["kind"]: int(row["cnt"]) for row in counts}
    pending_verify = int(kind_counts.get("verify", 0))
    pending_hunt = int(kind_counts.get("hunt", 0))
    return pending_verify == 0 and pending_hunt > 0


def dispatch_stop_reason(conn: Any, run_id: str) -> str:
    """Disambiguate an empty-claim stop using 3-bucket state and backpressure flag."""
    row = conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None or row["state"] != "active":
        return "paused_or_blocked"
    queued = conn.execute(
        "SELECT count(*) AS cnt FROM tasks WHERE run_id = ? AND state IN ('pending', 'failed', 'queued')",
        (run_id,),
    ).fetchone()["cnt"]
    if queued == 0:
        return "queue_drained"
    ledger = BudgetLedger(conn)
    b1 = ledger.get_remaining(run_id, BUCKET_1_HUNT)
    b2 = ledger.get_remaining(run_id, BUCKET_2_VERIFY)
    if b1 <= 0 and b2 > 0:
        return "verification_reserve_exhausted"
    if b1 <= 0 or b2 <= 0:
        return "budget_exhausted"
    if hunt_throttled_starved(ledger, conn, run_id):
        return "hunt_throttled_verify_starved"
    return "paused_or_blocked"


def max_event_seq(run_dir: str | Path) -> int:
    """Latest event seq (0 when ledger missing or empty)."""
    try:
        db_path = Path(run_dir) / "events.db"
        if not db_path.is_file():
            return 0
        with contextlib.closing(get_db_connection(db_path)) as conn:
            row = conn.execute("SELECT coalesce(max(seq), 0) AS s FROM events").fetchone()
            return int(row["s"]) if row is not None else 0
    except Exception:  # noqa: BLE001 — histogram is advisory
        return 0


def classify_failure_reason(error_code: str, reason: str) -> str:
    """Deterministic failure-cause classification for the run envelope histogram (`L4`)."""
    code = (error_code or "").strip().lower()
    text = (reason or "").lower()
    if "rate limited" in text or "429" in text:
        return "rate_limited"
    if (
        "violates" in text
        or "validation error" in text
        or "schema.json" in text
        or "validation_rejected" in code
        or "task_kind_mismatch" in text
        or "attempt_binding" in text
    ):
        return "schema_rejected"
    if code.startswith("auth") or "hostauth" in code:
        return "auth"
    if code == "timeout" or "timed out" in text:
        return "timeout"
    return "host_failure"


def dispatch_failure_histogram(run_dir: str | Path, since_seq: int) -> Dict[str, int]:
    """Classify session `attempt_failed` events into a reason histogram."""
    histogram: Dict[str, int] = {}
    try:
        with contextlib.closing(get_db_connection(Path(run_dir) / "events.db")) as conn:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = 'attempt_failed' AND seq > ? ORDER BY seq",
                (int(since_seq),),
            ).fetchall()
    except Exception:  # noqa: BLE001 — advisory telemetry only
        return histogram
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            continue
        category = classify_failure_reason(
            str(payload.get("error_code") or ""),
            str(payload.get("reason") or ""),
        )
        histogram[category] = histogram.get(category, 0) + 1
    return histogram


def blocked_on_snapshot(conn: Any, run_id: str) -> Dict[str, Any]:
    """Read-only stall disclosure: pending tasks by kind, bucket remainders, throttle flag."""
    ledger = BudgetLedger(conn)
    kind_rows = conn.execute(
        "SELECT kind, count(*) AS cnt FROM tasks WHERE run_id = ? "
        "AND state IN ('pending', 'failed', 'queued') GROUP BY kind",
        (run_id,),
    ).fetchall()
    kind_counts = {row["kind"]: int(row["cnt"]) for row in kind_rows}
    pending_total = sum(kind_counts.values())
    snapshot: Dict[str, Any] = {
        "pending_tasks": pending_total,
        "bucket_1_hunt_remaining": ledger.get_remaining(run_id, BUCKET_1_HUNT),
        "bucket_2_verify_remaining": ledger.get_remaining(run_id, BUCKET_2_VERIFY),
        "bucket_3_escalate_remaining": ledger.get_remaining(run_id, BUCKET_3_ESCALATE),
        "hunt_throttled": ledger.is_hunt_throttled(run_id),
    }
    if pending_total:
        snapshot["pending_kinds"] = {k: v for k, v in sorted(kind_counts.items())}
    return snapshot
