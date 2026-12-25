"""Single-transaction TaskQueue with dual-engine claim/submit semantics (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §5.1, §7 and SWR21-012:
- `enqueue`: idempotent by `task_key`; conflicting payload raises `ContentConflictError`.
- `claim`: monotonic `generation+1`; `in_session` writes `0600` `claim.json` + stores SHA-256
  only in `claims` table (stdout DTO NEVER includes plaintext token); `driver` has no lease timer.
  Deprecated v1 `start()` method removed.
- `next_batch`: per-bucket independent claiming (`Verify > Hunt`; Bucket 1 empty never stalls Bucket 2).
- `submit`: transport-only fence/prose strip (zero semantic repair), canonical SHA-256 verification,
  atomic `BEGIN IMMEDIATE` verification of generation/expiry/idempotency/conflict/schema/semantics,
  `--dry-run` rollback, single-transaction commit of `done` + coverage + usage + downstream enqueues.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, Iterable, List, Optional, Tuple

from auditkit.contracts.errors import (
    BudgetExhaustedError,
    ContentConflictError,
    InvalidInputError,
    LedgerCorruptError,
    StaleAttemptError,
    StateError,
    ValidationRejected,
)
from auditkit.contracts.schema_validator import (
    canonical_json_sha256,
    load_schema,
    validate,
    write_validation_log,
)
from auditkit.contracts.semantic_validator import semantic_check
from auditkit.contracts.types import Violation
from auditkit.ledger.budget import (
    ADJUDICATE_POOL,
    BUCKET_1_HUNT,
    BUCKET_2_VERIFY,
    BUCKET_3_ESCALATE,
    BudgetLedger,
)
from auditkit.ledger.db import check_version_compatibility
from auditkit.ledger.event_store import EventStore, utc_now_iso
from auditkit.ledger.usage import UsageRecord, parse_usage, store_usage

DEFAULT_PRIORITY = 10.0


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def strip_transport_envelope(raw: Any) -> Dict[str, Any]:
    """Strip only transport wrappers (markdown code fences / surrounding prose) before JSON parse.

    Semantic mutation or syntactic auto-repair of malformed JSON is strictly forbidden.
    """
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"Expected JSON object or string, got {type(raw).__name__}")

    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("Worker output root must be a JSON object")
        return parsed
    except json.JSONDecodeError:
        # Extract outermost balanced JSON object brace span if transport prose wrapped it
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            candidate = text[start : end + 1]
            parsed = json.loads(candidate)
            if not isinstance(parsed, dict):
                raise ValueError("Worker output root must be a JSON object")
            return parsed
        raise


def _resolve_bucket_for_spec(spec: Dict[str, Any], kind: str) -> str:
    if kind == "prove":
        return BUCKET_3_ESCALATE
    if kind == "verify":
        if spec.get("adjudicate"):
            return ADJUDICATE_POOL
        if spec.get("second_opinion"):
            return BUCKET_3_ESCALATE
        return BUCKET_2_VERIFY
    return BUCKET_1_HUNT


class TaskQueue:
    """Transactional task lifecycle manager backed by EventStore and BudgetLedger."""

    #: SDR21-013 / SWR21-012 ④: after its first rejection an in-flight attempt may be
    #: repaired and resubmitted in the original session at most this many times; the
    #: next rejection fails the attempt as retryable so the task is requeued instead.
    MAX_REPAIR_ROUNDS = 2

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.events = EventStore(conn)
        self.budget = BudgetLedger(conn)
        self._task_spec_schema = load_schema("task_spec")
        self._worker_result_schema = load_schema("worker_result")

    def enqueue(
        self,
        run_id: str,
        task_key: str,
        kind: str,
        spec: Dict[str, Any],
        priority: float = DEFAULT_PRIORITY,
        *,
        bucket_id: Optional[str] = None,
        validate_spec: bool = True,
        in_tx: bool = False,
    ) -> str:
        """Enqueue a task deterministically; idempotent on matching payload, `ContentConflictError` on mismatch."""
        if not isinstance(spec, dict):
            raise ValidationRejected("task spec must be a JSON object")

        if validate_spec:
            violations = validate(spec, self._task_spec_schema)
            if violations:
                raise ValidationRejected(
                    f"task_spec rejected for key '{task_key}': {violations[0]}",
                    violations=violations,
                )

        spec_digest = canonical_json_sha256(spec)
        spec_json = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        target_bucket = bucket_id or _resolve_bucket_for_spec(spec, kind)

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            check_version_compatibility(self.conn, run_id=run_id)
            run_row = self.conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if run_row is None:
                raise LedgerCorruptError(f"Run '{run_id}' does not exist")

            existing = self.conn.execute(
                "SELECT task_id, spec_digest FROM tasks WHERE run_id = ? AND task_key = ?",
                (run_id, task_key),
            ).fetchone()
            if existing is not None:
                if str(existing["spec_digest"]) == spec_digest:
                    if not in_tx:
                        self.conn.execute("COMMIT;")
                    return str(existing["task_id"])
                raise ContentConflictError(
                    f"CONTENT_CONFLICT: task_key '{task_key}' already enqueued with different payload digest",
                    details={
                        "run_id": run_id,
                        "task_key": task_key,
                        "existing_task_id": str(existing["task_id"]),
                        "existing_digest": str(existing["spec_digest"]),
                        "incoming_digest": spec_digest,
                    },
                )

            task_id = f"task-{uuid.uuid4().hex[:12]}"
            self.conn.execute(
                """
                INSERT INTO tasks (task_id, run_id, task_key, kind, bucket_id, state, priority, generation, spec_digest, spec_json)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, 0, ?, ?)
                """,
                (task_id, run_id, task_key, kind, target_bucket, float(priority), spec_digest, spec_json),
            )
            self.events.append_event(
                run_id,
                "task_enqueued",
                {"task_id": task_id, "task_key": task_key, "task_kind": kind, "bucket_id": target_bucket},
                in_tx=True,
            )
            if not in_tx:
                self.conn.execute("COMMIT;")
            return task_id
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def claim(
        self,
        task_id: str,
        mode: str = "driver",
        *,
        attempt_id: Optional[str] = None,
        ttl_seconds: int = 3600,
        run_dir: Optional[str | Path] = None,
        packet_ref: Optional[str] = None,
        in_tx: bool = False,
    ) -> Dict[str, Any]:
        """Atomically claim `task_id`, increment generation, reserve its bucket, and handle claim.json.

        - `in_session`: writes `0600` `tasks/<task_id>/attempts/<attempt_id>/claim.json`
          and stores SHA-256 digest in `claims` table; stdout offer NEVER exposes plaintext token.
        - `driver`: holds claim in memory only without wall-clock lease timeouts or disk token file.
        """
        if mode not in ("driver", "in_session"):
            raise InvalidInputError(f"Unsupported claim mode '{mode}'; expected 'driver' or 'in_session'")

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        created_claim_path: Optional[Path] = None
        try:
            trow = self.conn.execute(
                "SELECT task_id, run_id, kind, bucket_id, state, generation, spec_json FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if trow is None:
                raise InvalidInputError(f"Task '{task_id}' not found")

            run_id = str(trow["run_id"])
            check_version_compatibility(self.conn, run_id=run_id)
            rrow = self.conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if rrow is None:
                raise LedgerCorruptError(f"Run '{run_id}' missing")
            run_state = str(rrow["state"])

            if run_state == "ready":
                self.events.transition_state(run_id, "active", "first task attempt claimed", in_tx=True)
            elif run_state not in ("active", "adjudicating"):
                raise StateError(
                    f"Cannot claim task '{task_id}' while run '{run_id}' is in state '{run_state}'",
                    details={"run_id": run_id, "state": run_state},
                )

            if str(trow["state"]) not in ("pending", "failed"):
                raise StateError(
                    f"Task '{task_id}' is in state '{trow['state']}', cannot claim",
                    details={"task_id": task_id, "task_state": trow["state"]},
                )

            next_gen = int(trow["generation"]) + 1
            att_id = attempt_id or f"att-{uuid.uuid4().hex[:12]}"
            bucket_id = str(trow["bucket_id"] or BUCKET_1_HUNT)

            # Reserve from the task's isolated bucket. Continuation children
            # (cont:*) are priced at the bucket-1 configured fold-rate
            # multiplier (SDR21-019: 可配置的 continuation 折算倍率) so the
            # plan quota accounts their true cost instead of a flat 1.
            cont_pricing = 1.0
            try:
                row_key = self.conn.execute(
                    "SELECT task_key FROM tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                if row_key and str(row_key["task_key"] or "").startswith("cont:"):
                    cont_pricing = float(
                        self.budget.get_continuation_pricing(run_id).get("continuation_multiplier", 1.0)
                    )
            except (ValueError, TypeError, sqlite3.Error):
                cont_pricing = 1.0
            reserve_amount = max(1, int(round(cont_pricing)))
            self.budget.reserve(run_id, bucket_id, att_id, reserve_amount, in_tx=True)

            # Expire any prior unsubmitted attempts cleanly
            self.conn.execute(
                "UPDATE attempts SET status = 'superseded' WHERE task_id = ? AND status IN ('claimed', 'running')",
                (task_id,),
            )

            now_dt = datetime.datetime.now(datetime.timezone.utc)
            pkt_rel = packet_ref or f"tasks/{task_id}/packet.json"
            if mode == "in_session":
                expires_at = (now_dt + datetime.timedelta(seconds=max(1, int(ttl_seconds)))).isoformat()
                raw_token = secrets.token_urlsafe(32)
                token_sha = sha256_text(raw_token)
            else:
                expires_at = "driver-no-lease"
                raw_token = None
                token_sha = "driver-ephemeral"

            self.conn.execute(
                """
                INSERT INTO attempts (attempt_id, task_id, generation, mode, status, token_digest, expires_at)
                VALUES (?, ?, ?, ?, 'claimed', ?, ?)
                """,
                (att_id, task_id, next_gen, mode, token_sha, expires_at),
            )
            self.conn.execute("UPDATE tasks SET state = 'claimed', generation = ? WHERE task_id = ?", (next_gen, task_id))

            claim_file_rel = None
            if mode == "in_session":
                self.conn.execute(
                    """
                    INSERT INTO claims (attempt_id, run_id, task_id, token_sha256, generation, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (att_id, run_id, task_id, token_sha, next_gen, expires_at),
                )
                if run_dir is not None:
                    claim_rel = f"tasks/{task_id}/attempts/{att_id}/claim.json"
                    claim_abs = Path(run_dir) / claim_rel
                    claim_abs.parent.mkdir(parents=True, exist_ok=True)
                    claim_payload = {
                        "schema_version": "2.1",
                        "run_id": run_id,
                        "task_id": task_id,
                        "attempt_id": att_id,
                        "generation": next_gen,
                        "claim_token": raw_token,
                        "expires_at": expires_at,
                        "packet_ref": pkt_rel,
                        "bucket": bucket_id,
                    }
                    fd = os.open(claim_abs, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    created_claim_path = claim_abs
                    try:
                        os.write(fd, (json.dumps(claim_payload, indent=2) + "\n").encode("utf-8"))
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    os.chmod(claim_abs, 0o600)
                    claim_file_rel = claim_rel

            self.events.append_event(
                run_id,
                "attempt_claimed",
                {
                    "task_id": task_id,
                    "attempt_id": att_id,
                    "generation": next_gen,
                    "mode": mode,
                    "bucket_id": bucket_id,
                    "reserve_amount": reserve_amount,
                },
                in_tx=True,
            )
            if not in_tx:
                self.conn.execute("COMMIT;")

            # Stdout-safe return payload NEVER leaks raw `claim_token`
            offer: Dict[str, Any] = {
                "run_id": run_id,
                "task_id": task_id,
                "attempt_id": att_id,
                "generation": next_gen,
                "mode": mode,
                "kind": str(trow["kind"]),
                "bucket_id": bucket_id,
                "expires_at": expires_at,
                "packet_ref": pkt_rel,
            }
            if claim_file_rel:
                offer["claim_path"] = claim_file_rel
            return offer
        except Exception:
            if created_claim_path is not None:
                try:
                    created_claim_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def next_batch(
        self,
        run_id: str,
        limit: int = 1,
        *,
        mode: str = "in_session",
        run_dir: Optional[str | Path] = None,
        ttl_seconds: int = 3600,
        allowed_kinds: Optional[Iterable[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Claim up to `limit` queued tasks respecting per-bucket independent quota (`Verify > Hunt`)."""
        check_version_compatibility(self.conn, run_id=run_id)
        if limit <= 0:
            return []

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            kind_filter = ""
            kind_params: Tuple[Any, ...] = ()
            if allowed_kinds is not None:
                kinds = [str(k) for k in allowed_kinds]
                if not kinds:
                    self.conn.execute("ROLLBACK;")
                    return []
                kind_filter = f" AND kind IN ({','.join('?' for _ in kinds)})"
                kind_params = tuple(kinds)
            rows = self.conn.execute(
                f"""
                SELECT task_id, bucket_id, kind
                FROM tasks
                WHERE run_id = ? AND state IN ('pending', 'failed'){kind_filter}
                ORDER BY
                    priority DESC,
                    CASE bucket_id
                        WHEN 'adjudicate_pool' THEN 0
                        WHEN 'bucket_2_verify' THEN 1
                        WHEN 'bucket_3_escalate' THEN 2
                        ELSE 3
                    END ASC,
                    task_id ASC
                """,
                (run_id,) + kind_params,
            ).fetchall()

            claimed: List[Dict[str, Any]] = []
            for r in rows:
                if len(claimed) >= limit:
                    break
                bucket = str(r["bucket_id"])
                if self.budget.get_remaining(run_id, bucket) <= 0:
                    # Bucket 1 exhausted skips Hunt tasks while Bucket 2 Verify still runs!
                    continue
                try:
                    offer = self.claim(
                        str(r["task_id"]),
                        mode=mode,
                        run_dir=run_dir,
                        ttl_seconds=ttl_seconds,
                        in_tx=True,
                    )
                except BudgetExhaustedError:
                    # A continuation task may need reserve_amount > 1 while remaining == 1;
                    # skip it instead of rolling back the whole batch.
                    continue
                claimed.append(offer)

            self.conn.execute("COMMIT;")
            return claimed
        except Exception:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    def _resolve_claim_token(
        self,
        task_id: str,
        attempt_id: str,
        *,
        claim_token: Optional[str],
        claim_json_path: Optional[str | Path],
        run_dir: Optional[str | Path],
    ) -> Optional[str]:
        if claim_token:
            return claim_token
        candidate_path: Optional[Path] = None
        if claim_json_path is not None:
            candidate_path = Path(claim_json_path)
        elif run_dir is not None:
            p = Path(run_dir) / "tasks" / task_id / "attempts" / attempt_id / "claim.json"
            if p.is_file():
                candidate_path = p
        if candidate_path is not None and candidate_path.is_file():
            try:
                obj = json.loads(candidate_path.read_text(encoding="utf-8"))
                if isinstance(obj, dict) and obj.get("claim_token"):
                    return str(obj["claim_token"])
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def _write_conflict_log_and_event(
        self,
        *,
        run_id: str,
        task_id: str,
        attempt_id: str,
        raw_payload: Any,
        existing_digest: str,
        incoming_digest: str,
        validation_path: Optional[Path],
    ) -> None:
        violations = [
            Violation(
                path="$",
                message=f"CONTENT_CONFLICT: attempt '{attempt_id}' already committed with digest {existing_digest}, received {incoming_digest}",
                rule_id="content_conflict",
            )
        ]
        if validation_path is not None:
            write_validation_log(
                validation_path,
                task_id=task_id,
                attempt_id=attempt_id,
                raw_payload=raw_payload,
                violations=violations,
            )
        # Log warning as existing registered `attempt_failed` event (without altering original done projection)
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.events.append_event(
                run_id,
                "attempt_failed",
                {
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "error_code": "CONTENT_CONFLICT",
                    "reason": "Conflicting payload resubmitted for already-submitted attempt; original projection preserved",
                    "incoming_digest": incoming_digest,
                },
                in_tx=True,
            )
            self.conn.execute("COMMIT;")
        except Exception:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass

    def _record_rejection(
        self,
        exc: ValidationRejected,
        *,
        attempt_id: str,
        task_id: str,
        raw_payload: Any,
        validation_path: Optional[Path],
        dry_run: bool,
    ) -> None:
        """Write `validation.json` and enforce the bounded original-session repair loop.

        The per-attempt rejection count lives in `validation.json` (same attempt_id ⇒
        cumulative; a new attempt starts over). Dry runs log but do not count. Once
        the count reaches ``1 + MAX_REPAIR_ROUNDS`` the still-active attempt is failed
        as retryable (task requeued, budget released) and the error says so.
        """
        prior = 0
        if validation_path is not None and validation_path.is_file():
            try:
                old = json.loads(validation_path.read_text(encoding="utf-8"))
                if isinstance(old, dict) and old.get("attempt_id") == attempt_id:
                    prior = int(old.get("rejection_count") or 0)
            except (OSError, ValueError, TypeError):
                prior = 0
        count = prior if dry_run else prior + 1
        exhausted = False
        if not dry_run and count >= 1 + self.MAX_REPAIR_ROUNDS:
            row = self.conn.execute(
                "SELECT status FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            if row is not None and str(row["status"]) in ("claimed", "running"):
                self.fail_attempt(
                    attempt_id,
                    "VALIDATION_REJECTED",
                    f"repair rounds exhausted after {count} rejected submissions "
                    f"(max {self.MAX_REPAIR_ROUNDS} repairs); task requeued",
                    retryable=True,
                )
                exhausted = True
        bookkeeping = {
            "rejection_count": count,
            "repair_rounds_used": max(0, count - 1),
            "max_repair_rounds": self.MAX_REPAIR_ROUNDS,
            "requeued": exhausted,
            "dry_run": bool(dry_run),
        }
        if validation_path is not None:
            write_validation_log(
                validation_path,
                task_id=task_id,
                attempt_id=attempt_id,
                raw_payload=raw_payload,
                violations=list(exc.details.get("violations") or []),
                extra=bookkeeping,
            )
            exc.validation_path = str(validation_path)
            exc.details["validation_path"] = str(validation_path)
        exc.details.update(bookkeeping)
        if exhausted:
            exc.details["repair_rounds_exhausted"] = True
            exc.message = f"{exc.message} -- repair rounds exhausted; attempt failed and task requeued"

    def submit(
        self,
        attempt_id: str,
        result_input: Any,
        *,
        mode: Optional[str] = None,
        claim_token: Optional[str] = None,
        claim_json_path: Optional[str | Path] = None,
        validation_path: Optional[str | Path] = None,
        run_dir: Optional[str | Path] = None,
        dry_run: bool = False,
        manifest: Optional[Dict[str, Any]] = None,
        snapshot_root: Optional[str | Path] = None,
        downstream_specs: Optional[List[Dict[str, Any]]] = None,
        usage_data: Optional[Dict[str, Any]] = None,
        derived_events: Optional[List[Tuple[str, Dict[str, Any]]]] = None,
        in_tx_callback: Optional[Callable[[], None]] = None,
        allowed_card_ids: Optional[AbstractSet[str]] = None,
    ) -> Dict[str, Any]:
        """Validate and commit `attempt_id` result atomically per SD §5.1 single-TX sequence.

        ``in_tx_callback`` (SWR21-012 ⑥) runs inside the same BEGIN IMMEDIATE,
        right before COMMIT: the app layer uses it to register artifact rows and
        fan out derived Verify/connect tasks + events so a crash between the
        main commit and post-commit fan-out can never tear done-vs-downstream
        state. Any exception inside the callback rolls the WHOLE submission back
        (task stays claimable, no half-fanout survives).
        """
        raw_input = result_input
        if isinstance(raw_input, Path):
            raw_input = raw_input.read_text(encoding="utf-8")

        # 1. Resolve attempt/task metadata cleanly BEFORE parsing so stale,
        # superseded, expired, or unauthenticated callers cannot overwrite
        # validation.json or reset an active attempt's rejection counter.
        att_meta = self.conn.execute(
            """
            SELECT a.task_id, a.mode, a.status AS att_status, a.generation AS att_gen,
                   a.expires_at, t.run_id, t.generation AS task_gen
            FROM attempts a
            JOIN tasks t ON t.task_id = a.task_id
            WHERE a.attempt_id = ?
            """,
            (attempt_id,),
        ).fetchone()

        def _verify_in_session_auth(
            meta_row: Any,
            t_id: str,
            db_mode: str,
        ) -> None:
            if mode is not None and str(mode) != db_mode:
                raise StaleAttemptError(
                    f"Submit mode '{mode}' does not match attempt mode '{db_mode}' for '{attempt_id}'"
                )
            if db_mode != "in_session":
                return
            exp_str = str(meta_row["expires_at"])
            if exp_str and exp_str != "driver-no-lease":
                exp_dt = datetime.datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                if datetime.datetime.now(datetime.timezone.utc) > exp_dt:
                    raise StaleAttemptError(f"Attempt '{attempt_id}' lease expired at {exp_str}")
            claim_row = self.conn.execute(
                "SELECT token_sha256 FROM claims WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if claim_row is None:
                raise StaleAttemptError(
                    f"Missing claims row for in_session attempt '{attempt_id}' (fail-closed)"
                )
            tok = self._resolve_claim_token(
                t_id,
                attempt_id,
                claim_token=claim_token,
                claim_json_path=claim_json_path,
                run_dir=run_dir,
            )
            if not tok or not hmac.compare_digest(sha256_text(tok), str(claim_row["token_sha256"])):
                raise StaleAttemptError(
                    f"Missing or invalid claim_token for in_session attempt '{attempt_id}'"
                )

        resolved_val_path: Optional[Path] = None
        if validation_path is not None:
            resolved_val_path = Path(validation_path)
        elif run_dir is not None and att_meta is not None:
            resolved_val_path = Path(run_dir) / "tasks" / str(att_meta["task_id"]) / "validation.json"

        # 2. Transport-only strip + JSON parse
        try:
            parsed = strip_transport_envelope(raw_input)
        except (ValueError, json.JSONDecodeError) as exc:
            if att_meta is None:
                raise StaleAttemptError(f"Attempt '{attempt_id}' not found") from exc
            check_version_compatibility(self.conn, run_id=str(att_meta["run_id"]))
            if str(att_meta["att_status"]) in ("superseded", "expired", "failed", "submitted"):
                raise StaleAttemptError(
                    f"Attempt '{attempt_id}' is no longer active (status={att_meta['att_status']})"
                ) from exc
            if int(att_meta["att_gen"]) != int(att_meta["task_gen"]):
                raise StaleAttemptError(
                    f"Attempt '{attempt_id}' generation {att_meta['att_gen']} superseded by task generation {att_meta['task_gen']}"
                ) from exc
            _verify_in_session_auth(att_meta, str(att_meta["task_id"]), str(att_meta["mode"] or "driver"))
            viols = [Violation(path="$", message=f"Malformed JSON payload: {exc}", rule_id="json_parse")]
            rejection = ValidationRejected(
                f"Worker result transport decode failed: {exc}",
                violations=viols,
                validation_path=str(resolved_val_path) if resolved_val_path else None,
            )
            self._record_rejection(
                rejection,
                attempt_id=attempt_id,
                task_id=str(att_meta["task_id"]),
                raw_payload={"raw_text": str(raw_input)[:20000]},
                validation_path=resolved_val_path,
                dry_run=dry_run,
            )
            raise rejection from exc

        result_digest = canonical_json_sha256(parsed)

        # 3. Single BEGIN IMMEDIATE verification + atomic commit
        conflict_context: Optional[Dict[str, Any]] = None
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                """
                SELECT a.attempt_id, a.task_id, a.generation AS att_gen, a.mode AS att_mode,
                       a.status AS att_status, a.expires_at, a.result_digest, a.receipt_json,
                       t.run_id, t.kind AS task_kind, t.generation AS task_gen, t.state AS task_state
                FROM attempts a
                JOIN tasks t ON t.task_id = a.task_id
                WHERE a.attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()

            if row is None:
                raise StaleAttemptError(f"Attempt '{attempt_id}' not found")

            task_id = str(row["task_id"])
            run_id = str(row["run_id"])
            # Always trust the DB-recorded mode; never let a caller pass mode="driver"
            # to bypass in_session lease expiration or claim_token verification.
            att_mode = str(row["att_mode"] or "driver")
            att_status = str(row["att_status"])
            check_version_compatibility(self.conn, run_id=run_id)
            if mode is not None and str(mode) != att_mode:
                raise StaleAttemptError(
                    f"Submit mode '{mode}' does not match attempt mode '{att_mode}' for '{attempt_id}'"
                )

            if att_status in ("superseded", "expired", "failed"):
                raise StaleAttemptError(f"Attempt '{attempt_id}' is no longer active (status={att_status})")
            if int(row["att_gen"]) != int(row["task_gen"]):
                raise StaleAttemptError(
                    f"Attempt '{attempt_id}' generation {row['att_gen']} superseded by task generation {row['task_gen']}"
                )

            # Check already submitted: idempotent vs CONTENT_CONFLICT
            if att_status == "submitted":
                existing_digest = str(row["result_digest"] or "")
                if existing_digest == result_digest:
                    self.conn.execute("ROLLBACK;")
                    if row["receipt_json"]:
                        rec = json.loads(row["receipt_json"])
                        rec["idempotent_replay"] = True
                        rec["replayed"] = True
                        return rec
                    return {
                        "run_id": run_id,
                        "task_id": task_id,
                        "attempt_id": attempt_id,
                        "generation": int(row["att_gen"]),
                        "result_digest": existing_digest,
                        "idempotent_replay": True,
                        "replayed": True,
                    }
                # Conflict: stash metadata, ROLLBACK so original projection untouched, then raise after logging!
                conflict_context = {
                    "run_id": run_id,
                    "task_id": task_id,
                    "existing_digest": existing_digest,
                    "incoming_digest": result_digest,
                }
                raise ContentConflictError(
                    f"CONTENT_CONFLICT: attempt '{attempt_id}' already submitted with digest {existing_digest}",
                    details=conflict_context,
                )

            # In-session lease & token verification (fail-closed when claims row missing)
            _verify_in_session_auth(row, task_id, att_mode)

            # Schema & semantic checks INSIDE rollback safety envelope
            violations = validate(parsed, self._worker_result_schema)
            expected_kind = str(row["task_kind"])
            if parsed.get("kind") != expected_kind:
                violations.append(
                    Violation(
                        path="$.kind",
                        message=(
                            f"worker_result.kind '{parsed.get('kind')}' != task kind '{expected_kind}' "
                            f"(submit records matching claimed task kind '{expected_kind}')"
                        ),
                        rule_id="task_kind_mismatch",
                    )
                )
            if parsed.get("task_id") != task_id:
                violations.append(
                    Violation(
                        path="$.task_id",
                        message=f"worker_result.task_id '{parsed.get('task_id')}' != '{task_id}'",
                        rule_id="attempt_binding",
                    )
                )
            if parsed.get("attempt_id") != attempt_id:
                violations.append(
                    Violation(
                        path="$.attempt_id",
                        message=f"worker_result.attempt_id '{parsed.get('attempt_id')}' != '{attempt_id}'",
                        rule_id="attempt_binding",
                    )
                )
            if not violations:
                violations.extend(
                    semantic_check(
                        "worker_result",
                        parsed,
                        {
                            "manifest": manifest,
                            "current_run_id": run_id,
                            "snapshot_root": snapshot_root,
                            "expected_kind": expected_kind,
                            "allowed_card_ids": allowed_card_ids,
                        },
                    )
                )

            if violations:
                raise ValidationRejected(
                    f"Submission rejected with {len(violations)} validation error(s)",
                    violations=violations,
                    validation_path=str(resolved_val_path) if resolved_val_path else None,
                )

            if dry_run:
                self.conn.execute("ROLLBACK;")
                return {
                    "dry_run": True,
                    "valid": True,
                    "run_id": run_id,
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "generation": int(row["att_gen"]),
                    "result_digest": result_digest,
                }

            # 4. Atomic Commit: settle budget + done + coverage + usage + downstream enqueues + events
            self.budget._apply_settle(attempt_id, actual_amount=None, run_id=run_id)

            for cov in parsed.get("coverage") or []:
                snap_id = str(cov["snapshot_id"])
                uid = str(cov["unit_id"])
                dim = str(cov["dimension"])
                src = str(cov.get("source") or att_mode)
                conf = str(cov.get("confidence") or "exact")
                for rng in cov.get("ranges") or []:
                    self.conn.execute(
                        """
                        INSERT INTO coverage_intervals (
                            run_id, snapshot_id, unit_id, path, dimension,
                            start_line, end_line, attempt_id, source, confidence
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            snap_id,
                            uid,
                            str(rng["path"]),
                            dim,
                            int(rng["line_start"]),
                            int(rng["line_end"]),
                            attempt_id,
                            src,
                            conf,
                        ),
                    )

            now = utc_now_iso()
            # SD §1.4 / §1.5: never accept worker self-reported usage; only host/service-supplied `usage_data`.
            raw_usage = usage_data
            if raw_usage is not None:
                usage_rec = parse_usage(raw_usage)
                if usage_rec.attempt_id != attempt_id:
                    raise ValidationRejected(
                        f"usage.attempt_id '{usage_rec.attempt_id}' does not match submitted attempt '{attempt_id}'",
                        violations=[
                            Violation(
                                path="$.usage.attempt_id",
                                message=f"expected '{attempt_id}', got '{usage_rec.attempt_id}'",
                                rule_id="attempt_binding",
                            )
                        ],
                    )
            else:
                usage_rec = UsageRecord(
                    attempt_id=attempt_id,
                    dimension="tokens",
                    availability="unavailable",
                    value=None,
                    unit="tokens",
                    source=att_mode,
                    reason="host did not emit usage telemetry",
                )
            store_usage(self.conn, run_id, usage_rec, now)

            derived_task_ids: List[str] = []
            for dspec in downstream_specs or []:
                dkind = str(dspec.get("kind") or dspec["spec"]["task_kind"])
                dkey = str(dspec["task_key"])
                dprio = float(dspec.get("priority", DEFAULT_PRIORITY))
                dbucket = dspec.get("bucket_id")
                tid = self.enqueue(
                    run_id,
                    dkey,
                    dkind,
                    dspec["spec"],
                    priority=dprio,
                    bucket_id=dbucket,
                    in_tx=True,
                )
                derived_task_ids.append(tid)

            for ev_type, ev_payload in derived_events or []:
                self.events.append_event(run_id, ev_type, ev_payload, in_tx=True)

            rev = self.events.append_event(
                run_id,
                "attempt_submitted",
                {
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "generation": int(row["att_gen"]),
                    "payload_sha256": result_digest,
                    "kind": str(parsed["kind"]),
                },
                in_tx=True,
            )

            receipt = {
                "run_id": run_id,
                "task_id": task_id,
                "attempt_id": attempt_id,
                "generation": int(row["att_gen"]),
                "result_digest": result_digest,
                "revision": rev,
                "derived_task_ids": derived_task_ids,
                "committed_at": now,
            }
            self.conn.execute(
                "UPDATE attempts SET status = 'submitted', result_digest = ?, receipt_json = ? WHERE attempt_id = ?",
                (result_digest, json.dumps(receipt), attempt_id),
            )
            self.conn.execute("UPDATE tasks SET state = 'done' WHERE task_id = ?", (task_id,))
            if in_tx_callback is not None:
                # Still inside BEGIN IMMEDIATE: a callback failure rolls back the
                # entire submission (done + coverage + artifacts + fan-out).
                in_tx_callback()
            self.conn.execute("COMMIT;")
            return receipt

        except ContentConflictError:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            if conflict_context is not None:
                self._write_conflict_log_and_event(
                    run_id=conflict_context["run_id"],
                    task_id=conflict_context["task_id"],
                    attempt_id=attempt_id,
                    raw_payload=parsed,
                    existing_digest=conflict_context["existing_digest"],
                    incoming_digest=conflict_context["incoming_digest"],
                    validation_path=resolved_val_path,
                )
            raise
        except ValidationRejected as exc:
            # Raised by schema/semantic checks or by the in-TX acceptance callback
            # (e.g. finding.schema violations): roll back, log, count the round.
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            self._record_rejection(
                exc,
                attempt_id=attempt_id,
                task_id=str(att_meta["task_id"]) if att_meta else "unknown",
                raw_payload=parsed,
                validation_path=resolved_val_path,
                dry_run=dry_run,
            )
            raise
        except Exception as exc:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            if isinstance(exc, sqlite3.DatabaseError):
                raise LedgerCorruptError(f"Database corruption during submit: {exc}") from exc
            raise

    def fail_attempt(
        self,
        attempt_id: str,
        error_code: str,
        reason: str,
        *,
        retryable: bool = True,
        quarantine: bool = False,
        in_tx: bool = False,
    ) -> None:
        """Mark attempt failed, release reserved budget (unless quarantined), and update task state."""
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                """
                SELECT a.task_id, a.status, t.run_id
                FROM attempts a JOIN tasks t ON t.task_id = a.task_id
                WHERE a.attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
            if row is None:
                raise InvalidInputError(f"Attempt '{attempt_id}' not found")
            if str(row["status"]) not in ("claimed", "running"):
                if not in_tx:
                    self.conn.execute("ROLLBACK;")
                return

            run_id = str(row["run_id"])
            task_id = str(row["task_id"])
            self.conn.execute("UPDATE attempts SET status = 'failed' WHERE attempt_id = ?", (attempt_id,))

            if quarantine:
                self.budget._apply_settle(attempt_id, actual_amount=None, run_id=run_id)
                new_task_state = "quarantined"
            else:
                self.budget._apply_release(attempt_id, run_id=run_id)
                new_task_state = "failed" if retryable else "quarantined"

            self.conn.execute("UPDATE tasks SET state = ? WHERE task_id = ?", (new_task_state, task_id))
            # Telemetry honesty (live-run lesson: two runs showed usage coverage
            # conflating "attempt never completed" with "telemetry missing"):
            # a failed attempt has no host usage envelope, so record that fact
            # explicitly instead of leaving the attempt absent from usage.
            self.conn.execute(
                """
                INSERT OR IGNORE INTO usage_records (
                    attempt_id, run_id, dimension, availability, value,
                    input_tokens, output_tokens, unit, source, reason,
                    schema_version, recorded_at
                ) VALUES (?, ?, 'tokens', 'unavailable', NULL, NULL, NULL,
                          'tokens', 'program', ?, '2.1', ?)
                """,
                (
                    attempt_id,
                    run_id,
                    f"attempt failed ({error_code}): {str(reason or '')[:180]}",
                    utc_now_iso(),
                ),
            )
            self.events.append_event(
                run_id,
                "attempt_failed",
                {
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "error_code": error_code,
                    "reason": reason,
                    "retryable": retryable,
                    "quarantined": bool(quarantine),
                },
                in_tx=True,
            )
            if new_task_state == "quarantined":
                self.events.append_event(
                    run_id,
                    "analysis_gap_recorded",
                    {
                        "gap_kind": "coverage_gap",
                        "reason": f"task quarantined ({error_code}): {reason}",
                        "task_id": task_id,
                        "attempt_id": attempt_id,
                        "error_code": error_code,
                    },
                    in_tx=True,
                )
            if not in_tx:
                self.conn.execute("COMMIT;")
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def release_claim(self, attempt_id: str, *, reason: str = "released", in_tx: bool = False) -> None:
        """Release an unsubmitted claim cleanly back to `pending` (e.g. on pause).

        Emits `attempt_released` in the same transaction so event replay (and
        `resume --salvage`) projects the task back to `pending` instead of
        leaving a ghost `claimed` state whose only attempt is `expired`.
        """
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                """
                SELECT a.task_id, a.status, t.run_id
                FROM attempts a JOIN tasks t ON t.task_id = a.task_id
                WHERE a.attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
            if row is None or str(row["status"]) not in ("claimed", "running"):
                if not in_tx:
                    self.conn.execute("ROLLBACK;")
                return
            self.budget._apply_release(attempt_id, run_id=str(row["run_id"]))
            self.conn.execute("UPDATE attempts SET status = 'expired' WHERE attempt_id = ?", (attempt_id,))
            self.conn.execute("UPDATE tasks SET state = 'pending' WHERE task_id = ?", (str(row["task_id"]),))
            self.events.append_event(
                str(row["run_id"]),
                "attempt_released",
                {"task_id": str(row["task_id"]), "attempt_id": attempt_id, "reason": reason},
                in_tx=True,
            )
            if not in_tx:
                self.conn.execute("COMMIT;")
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def reclaim_expired_attempts(self, run_id: str) -> List[str]:
        """Reclaim ONLY `in_session` attempts whose TTL elapsed (`driver` attempts never time out on leases)."""
        now = datetime.datetime.now(datetime.timezone.utc)
        rows = self.conn.execute(
            """
            SELECT a.attempt_id, a.task_id, a.expires_at, a.mode
            FROM attempts a
            JOIN tasks t ON t.task_id = a.task_id
            WHERE t.run_id = ? AND a.status IN ('claimed', 'running') AND a.mode = 'in_session'
            """,
            (run_id,),
        ).fetchall()
        reclaimed: List[str] = []
        for r in rows:
            exp_str = str(r["expires_at"])
            if not exp_str or exp_str == "driver-no-lease":
                continue
            try:
                exp_dt = datetime.datetime.fromisoformat(exp_str)
            except ValueError:
                continue
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
            if now > exp_dt:
                self.release_claim(str(r["attempt_id"]))
                reclaimed.append(str(r["attempt_id"]))
        return reclaimed

    def reclaim_driver_orphans(self, run_id: str) -> List[str]:
        """Release ALL `driver`-mode attempts still `claimed` (orphans of a dead driver process).

        `driver` attempts carry no wall-clock lease (`driver-no-lease`), so a crashed
        driver process strands them forever: neither `next_batch` nor lease expiry can
        pick them up again. This is the documented recovery path (SD §3.2 orphan
        reclaim): invoked on driver `run` (re)start, on `resume`, and by
        `pause --reclaim`. Each release requeues the task to `pending` in the same
        transaction as its `attempt_released` event and returns the reserved budget.
        """
        rows = self.conn.execute(
            """
            SELECT a.attempt_id
            FROM attempts a
            JOIN tasks t ON t.task_id = a.task_id
            WHERE t.run_id = ? AND a.status IN ('claimed', 'running') AND a.mode = 'driver'
            """,
            (run_id,),
        ).fetchall()
        reclaimed: List[str] = []
        for r in rows:
            self.release_claim(str(r["attempt_id"]), reason="driver_orphan_reclaimed")
            reclaimed.append(str(r["attempt_id"]))
        return reclaimed

    def has_active_leases(self, run_id: str, mode: Optional[str] = None) -> bool:
        """Return True if any active claimed attempt exists (used to block hot-switch to driver)."""
        now = datetime.datetime.now(datetime.timezone.utc)
        rows = self.conn.execute(
            """
            SELECT a.attempt_id, a.mode, a.expires_at
            FROM attempts a
            JOIN tasks t ON t.task_id = a.task_id
            WHERE t.run_id = ? AND a.status IN ('claimed', 'running')
            """,
            (run_id,),
        ).fetchall()
        for r in rows:
            if mode is not None and str(r["mode"]) != mode:
                continue
            exp_str = str(r["expires_at"])
            if exp_str == "driver-no-lease":
                return True
            try:
                exp_dt = datetime.datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                if now <= exp_dt:
                    return True
            except ValueError:
                return True
        return False
