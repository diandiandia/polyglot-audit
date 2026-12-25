"""Three-bucket isolated budget ledger with atomic SQL concurrency control (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §7, SYSTEM_DESIGN §3.4 and SWR21-013:
- Buckets: `bucket_1_hunt` (planned hunt + continuation multiplier),
  `bucket_2_verify` (exclusive verify base; Hunt strictly forbidden),
  `bucket_3_escalate` (high-risk 2nd opinion + optional S4, S4 defaults to 0),
  plus `adjudicate_pool` (independent increment for `finalize --adjudicate`).
- Atomic single-row conditional UPDATE inside BEGIN IMMEDIATE enforces mutex on the last 1 slot.
- `top_up(run_id, bucket, amount)` proportionally adjusts `bucket_2_verify` when topping up Bucket 1,
  and NEVER alters `runs.state` (`paused` stays `paused`).
- Forbids idle `bucket_2_verify -> bucket_1_hunt` backflow; permits explicit `bucket_2_verify -> bucket_3_escalate`
  only once the Hunt/Verify backlog has drained (tail residual, `resume --cede-verify N`).
- Bucket-3 metadata is enforced, not decorative: `max_second_opinion_per_candidate` (effective 0|1)
  gates second-opinion dispatch, and S4 reservations go through `reserve_s4`/`settle_s4`, which
  require `enable_s4` and keep `s4_consumed <= s4_limit` (S4 shares bucket 3, so an authorized
  `s4_limit` follows the bucket-3 limit across top-up/cede).
"""

from __future__ import annotations

import json
import math
import sqlite3
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import BudgetExhaustedError, InvalidInputError, LedgerCorruptError, StateError
from auditkit.ledger.event_store import EventStore

BUCKET_1_HUNT = "bucket_1_hunt"
BUCKET_2_VERIFY = "bucket_2_verify"
BUCKET_3_ESCALATE = "bucket_3_escalate"
ADJUDICATE_POOL = "adjudicate_pool"


class BudgetLedger:
    """Manages isolated task-dimension buckets, atomic reserve/settle, top-ups, and backpressure."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.events = EventStore(conn)

    def init_three_buckets(
        self,
        run_id: str,
        *,
        bucket_1_hunt: int,
        bucket_2_verify: int,
        bucket_3_escalate: int = 0,
        continuation_multiplier: float = 1.0,
        max_continuation_per_unit: int = 8,
        verify_ratio: float = 1.0,
        token_soft_limit: Optional[int] = None,
        max_second_opinion_per_candidate: int = 1,
        enable_s4: bool = False,
        in_tx: bool = False,
    ) -> None:
        """Initialize isolated buckets B1, B2, B3 for a prepared run."""
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            b1_meta = {
                "continuation_multiplier": float(continuation_multiplier),
                "max_continuation_per_unit": int(max_continuation_per_unit),
            }
            b2_meta = {
                "verify_ratio": float(verify_ratio),
                "calibrated_candidate_rate": None,
                "token_soft_limit": token_soft_limit,
                "token_soft_consumed": 0,
            }
            if int(max_second_opinion_per_candidate) < 0:
                raise InvalidInputError("max_second_opinion_per_candidate must be >= 0")
            b3_meta = {
                # Effective cap: the idempotency key `verify:second-opinion:<finding_id>`
                # admits at most one task per finding, so values > 1 act as 1; 0 disables.
                "max_second_opinion_per_candidate": min(int(max_second_opinion_per_candidate), 1),
                "enable_s4": bool(enable_s4),
                "s4_limit": int(bucket_3_escalate if enable_s4 else 0),
                "s4_consumed": 0,
            }
            for dim, lim, meta in (
                (BUCKET_1_HUNT, int(bucket_1_hunt), b1_meta),
                (BUCKET_2_VERIFY, int(bucket_2_verify), b2_meta),
                (BUCKET_3_ESCALATE, int(bucket_3_escalate), b3_meta),
            ):
                if lim < 0:
                    raise InvalidInputError(f"Bucket '{dim}' limit must be >= 0, got {lim}")
                self._upsert_bucket(run_id, dim, "enforced", lim, "tasks", meta)
                self.events.append_event(
                    run_id,
                    "budget_adjusted",
                    {"operation": "init", "bucket_id": dim, "delta": lim, "new_limit": lim},
                    in_tx=True,
                )
            if enable_s4:
                self.events.append_event(
                    run_id,
                    "budget_adjusted",
                    {
                        "operation": "authorize_s4",
                        "bucket_id": BUCKET_3_ESCALATE,
                        "delta": 0,
                        "s4_limit": int(bucket_3_escalate),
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

    def _upsert_bucket(
        self,
        run_id: str,
        dimension: str,
        mode: str,
        limit_val: int,
        unit: str,
        meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO budget_dimensions (run_id, dimension, mode, limit_val, settled, reserved, unit, metadata_json)
            VALUES (?, ?, ?, ?, 0, 0, ?, ?)
            ON CONFLICT(run_id, dimension) DO UPDATE SET
                mode = excluded.mode,
                limit_val = excluded.limit_val,
                unit = excluded.unit,
                metadata_json = excluded.metadata_json
            """,
            (run_id, dimension, mode, int(limit_val), unit, json.dumps(meta or {})),
        )

    def set_budget(
        self,
        run_id: str,
        dimension: str,
        mode: str,
        limit_val: int,
        unit: str = "tasks",
        *,
        in_tx: bool = False,
    ) -> None:
        """Create or update a budget dimension limit cleanly inside transaction."""
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self._upsert_bucket(run_id, dimension, mode, limit_val, unit)
            if not in_tx:
                self.conn.execute("COMMIT;")
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def get_remaining(self, run_id: str, dimension: str) -> int:
        """Return remaining atomic capacity `(limit_val - settled - reserved)` for one bucket."""
        row = self.conn.execute(
            "SELECT limit_val, settled, reserved FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
            (run_id, dimension),
        ).fetchone()
        if row is None:
            return 0
        return max(0, int(row["limit_val"]) - int(row["settled"]) - int(row["reserved"]))

    def reserve(
        self,
        run_id: str,
        dimension: str,
        attempt_id: str,
        amount: int = 1,
        *,
        in_tx: bool = False,
        allow_unavailable_passthrough: bool = False,
    ) -> bool:
        """Atomically reserve `amount` from `dimension`, failing on exhaustion (`BudgetExhaustedError`)."""
        if amount < 0:
            raise InvalidInputError(f"Reserve amount must be >= 0, got {amount}")
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            res = self._apply_reserve(run_id, dimension, attempt_id, amount, allow_unavailable_passthrough)
            if not in_tx:
                self.conn.execute("COMMIT;")
            return res
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def _apply_reserve(
        self,
        run_id: str,
        dimension: str,
        attempt_id: str,
        amount: int,
        allow_unavailable_passthrough: bool = False,
    ) -> bool:
        existing = self.conn.execute(
            "SELECT state FROM reservations WHERE attempt_id = ? AND dimension = ?",
            (attempt_id, dimension),
        ).fetchone()
        if existing is not None:
            return True

        row = self.conn.execute(
            "SELECT mode, limit_val, settled, reserved FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
            (run_id, dimension),
        ).fetchone()
        if row is None:
            if allow_unavailable_passthrough:
                return False
            raise BudgetExhaustedError(
                f"Budget bucket '{dimension}' is uninitialized or exhausted for run '{run_id}'",
                bucket=dimension,
                dimension=dimension,
            )

        mode = str(row["mode"])
        if mode != "enforced":
            self.conn.execute(
                """
                INSERT INTO reservations (attempt_id, run_id, dimension, reserved_val, settled_val, state)
                VALUES (?, ?, ?, ?, NULL, 'reserved')
                """,
                (attempt_id, run_id, dimension, amount),
            )
            return True

        cur = self.conn.execute(
            """
            UPDATE budget_dimensions
            SET reserved = reserved + ?
            WHERE run_id = ? AND dimension = ?
              AND (settled + reserved + ?) <= limit_val
            """,
            (amount, run_id, dimension, amount),
        )
        if cur.rowcount == 0:
            rem = max(0, int(row["limit_val"]) - int(row["settled"]) - int(row["reserved"]))
            raise BudgetExhaustedError(
                f"Bucket '{dimension}' exhausted (requested={amount}, remaining={rem})",
                bucket=dimension,
                dimension=dimension,
                details={"requested": amount, "remaining": rem, "limit": int(row["limit_val"])},
            )

        self.conn.execute(
            """
            INSERT INTO reservations (attempt_id, run_id, dimension, reserved_val, settled_val, state)
            VALUES (?, ?, ?, ?, NULL, 'reserved')
            """,
            (attempt_id, run_id, dimension, amount),
        )
        return True

    def release(self, attempt_id: str, run_id: Optional[str] = None, *, in_tx: bool = False) -> int:
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            released = self._apply_release(attempt_id, run_id)
            if not in_tx:
                self.conn.execute("COMMIT;")
            return released
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def _apply_release(self, attempt_id: str, run_id: Optional[str] = None) -> int:
        rows = self.conn.execute(
            "SELECT run_id, dimension, reserved_val FROM reservations WHERE attempt_id = ? AND state = 'reserved'",
            (attempt_id,),
        ).fetchall()
        total = 0
        for r in rows:
            rid = run_id or str(r["run_id"])
            val = int(r["reserved_val"])
            self.conn.execute(
                """
                UPDATE budget_dimensions
                SET reserved = MAX(0, reserved - ?)
                WHERE run_id = ? AND dimension = ?
                """,
                (val, rid, r["dimension"]),
            )
            self.conn.execute(
                "UPDATE reservations SET state = 'released', settled_val = 0 WHERE attempt_id = ? AND dimension = ?",
                (attempt_id, r["dimension"]),
            )
            if str(r["dimension"]) == BUCKET_3_ESCALATE:
                meta = self.get_dimension_metadata(rid, BUCKET_3_ESCALATE)
                active = list(meta.get("s4_active_reservations") or [])
                if attempt_id in active:
                    meta["s4_active_reservations"] = [k for k in active if k != attempt_id]
                    self._write_dimension_metadata(rid, BUCKET_3_ESCALATE, meta)
            total += val
        return total

    def settle(
        self,
        attempt_id: str,
        actual_amount: Optional[int] = None,
        run_id: Optional[str] = None,
        *,
        in_tx: bool = False,
    ) -> int:
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            settled = self._apply_settle(attempt_id, actual_amount, run_id)
            if not in_tx:
                self.conn.execute("COMMIT;")
            return settled
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def _apply_settle(
        self,
        attempt_id: str,
        actual_amount: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> int:
        rows = self.conn.execute(
            "SELECT run_id, dimension, reserved_val FROM reservations WHERE attempt_id = ? AND state = 'reserved'",
            (attempt_id,),
        ).fetchall()
        total = 0
        for r in rows:
            rid = run_id or str(r["run_id"])
            res_val = int(r["reserved_val"])
            settle_val = res_val if actual_amount is None else int(actual_amount)
            self.conn.execute(
                """
                UPDATE budget_dimensions
                SET reserved = MAX(0, reserved - ?),
                    settled = settled + ?
                WHERE run_id = ? AND dimension = ?
                """,
                (res_val, settle_val, rid, r["dimension"]),
            )
            self.conn.execute(
                "UPDATE reservations SET state = 'settled', settled_val = ? WHERE attempt_id = ? AND dimension = ?",
                (settle_val, attempt_id, r["dimension"]),
            )
            total += settle_val
        return total

    def top_up(self, run_id: str, bucket: str, amount: int, *, in_tx: bool = False) -> Dict[str, Any]:
        """Add quota to `bucket`; when topping up Hunt B1, proportionally reserve/expand Verify B2.

        NEVER mutates `runs.state` (a `paused` run remains `paused`).
        """
        if bucket not in (BUCKET_1_HUNT, BUCKET_2_VERIFY, BUCKET_3_ESCALATE, ADJUDICATE_POOL):
            raise InvalidInputError(f"Unsupported top-up bucket '{bucket}'")
        if amount <= 0:
            raise InvalidInputError(f"top-up amount must be > 0, got {amount}")

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT limit_val, metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
                (run_id, bucket),
            ).fetchone()
            if row is None and bucket == ADJUDICATE_POOL:
                self._upsert_bucket(run_id, ADJUDICATE_POOL, "enforced", amount, "tasks")
                new_lim = amount
            elif row is None:
                raise LedgerCorruptError(f"Bucket '{bucket}' missing for run '{run_id}'")
            else:
                new_lim = int(row["limit_val"]) + amount
                self.conn.execute(
                    "UPDATE budget_dimensions SET limit_val = ? WHERE run_id = ? AND dimension = ?",
                    (new_lim, run_id, bucket),
                )

            self.events.append_event(
                run_id,
                "budget_adjusted",
                {"operation": "top_up", "bucket_id": bucket, "delta": amount, "new_limit": new_lim},
                in_tx=True,
            )
            if bucket == BUCKET_3_ESCALATE:
                self._grow_s4_limit(run_id, amount)

            verify_added = 0
            if bucket == BUCKET_1_HUNT:
                b2_row = self.conn.execute(
                    "SELECT limit_val, metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
                    (run_id, BUCKET_2_VERIFY),
                ).fetchone()
                if b2_row is not None:
                    b2_meta = json.loads(b2_row["metadata_json"] or "{}")
                    rate = b2_meta.get("calibrated_candidate_rate")
                    ratio = float(rate) if isinstance(rate, (int, float)) and rate > 0 else float(b2_meta.get("verify_ratio", 1.0))
                    verify_added = max(1, math.ceil(amount * ratio))
                    b2_new_lim = int(b2_row["limit_val"]) + verify_added
                    self.conn.execute(
                        "UPDATE budget_dimensions SET limit_val = ? WHERE run_id = ? AND dimension = ?",
                        (b2_new_lim, run_id, BUCKET_2_VERIFY),
                    )
                    self.events.append_event(
                        run_id,
                        "budget_adjusted",
                        {
                            "operation": "top_up_verify_sync",
                            "bucket_id": BUCKET_2_VERIFY,
                            "delta": verify_added,
                            "new_limit": b2_new_lim,
                        },
                        in_tx=True,
                    )

            if not in_tx:
                self.conn.execute("COMMIT;")
            return {
                "bucket": bucket,
                "added": amount,
                "new_limit": new_lim,
                "verify_bucket_added": verify_added,
                # Coupling transparency (`RUN-LESSONS sf-005`): disclose the rule
                # behind verify_bucket_added so top-up arithmetic is predictable.
                "verify_sync_rule": (
                    f"B2 += ceil({amount} x rate={ratio:g}) = {verify_added}" if verify_added > 0 else None
                ),
            }
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def cede_bucket2_to_bucket3(
        self,
        run_id: str,
        amount: int,
        *,
        target_bucket: str = BUCKET_3_ESCALATE,
        in_tx: bool = False,
    ) -> Dict[str, int]:
        """Transfer idle tail Verify quota ONLY to Escalate Pool B3; strictly blocks backflow into Hunt B1.

        Only the *tail* residual may move: while any Hunt (bucket 1) or Verify
        (bucket 2) task is still pending/claimed/retryable, the reservation is
        still needed and the cede is refused (`StateError`). Two
        `budget_adjusted` events (bucket 2 `-amount`, bucket 3 `+amount`) keep
        event replay of per-bucket limits exact.
        """
        if target_bucket != BUCKET_3_ESCALATE:
            raise InvalidInputError(
                f"Verify Bucket 2 backflow to '{target_bucket}' is forbidden; only '{BUCKET_3_ESCALATE}' allowed"
            )
        if amount <= 0:
            raise InvalidInputError("Cede amount must be > 0")
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            backlog = int(self.conn.execute(
                """
                SELECT count(*) FROM tasks
                WHERE run_id = ? AND bucket_id IN (?, ?) AND state IN ('pending', 'claimed', 'failed')
                """,
                (run_id, BUCKET_1_HUNT, BUCKET_2_VERIFY),
            ).fetchone()[0])
            if backlog:
                raise StateError(
                    f"Cede refused: {backlog} Hunt/Verify task(s) not yet drained; only the tail "
                    "bucket-2 residual may be ceded to bucket 3"
                )
            cur = self.conn.execute(
                """
                UPDATE budget_dimensions
                SET limit_val = limit_val - ?
                WHERE run_id = ? AND dimension = ?
                  AND (limit_val - settled - reserved) >= ?
                """,
                (amount, run_id, BUCKET_2_VERIFY, amount),
            )
            if cur.rowcount == 0:
                rem = self.get_remaining(run_id, BUCKET_2_VERIFY)
                raise BudgetExhaustedError(
                    f"Insufficient idle Verify quota to cede {amount} (remaining={rem})",
                    bucket=BUCKET_2_VERIFY,
                )
            self.conn.execute(
                "UPDATE budget_dimensions SET limit_val = limit_val + ? WHERE run_id = ? AND dimension = ?",
                (amount, run_id, BUCKET_3_ESCALATE),
            )
            self._grow_s4_limit(run_id, amount)
            for bucket_id, delta in ((BUCKET_2_VERIFY, -amount), (BUCKET_3_ESCALATE, amount)):
                self.events.append_event(
                    run_id,
                    "budget_adjusted",
                    {"operation": "cede_b2_to_b3", "bucket_id": bucket_id, "delta": delta},
                    in_tx=True,
                )
            if not in_tx:
                self.conn.execute("COMMIT;")
            return {
                "bucket_2_remaining": self.get_remaining(run_id, BUCKET_2_VERIFY),
                "bucket_3_remaining": self.get_remaining(run_id, BUCKET_3_ESCALATE),
            }
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    # ------------------------------------------------------------------
    # Bucket-3 sub-controls: second-opinion cap and S4 sub-quota.
    # ------------------------------------------------------------------
    def _write_dimension_metadata(self, run_id: str, dimension: str, meta: Dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE budget_dimensions SET metadata_json = ? WHERE run_id = ? AND dimension = ?",
            (json.dumps(meta), run_id, dimension),
        )

    def _grow_s4_limit(self, run_id: str, amount: int) -> None:
        """S4 shares bucket 3: an authorized S4 sub-quota grows with bucket-3 additions."""
        meta = self.get_dimension_metadata(run_id, BUCKET_3_ESCALATE)
        if meta.get("enable_s4"):
            meta["s4_limit"] = int(meta.get("s4_limit") or 0) + int(amount)
            self._write_dimension_metadata(run_id, BUCKET_3_ESCALATE, meta)

    def second_opinion_cap(self, run_id: str) -> int:
        """Effective per-finding second-opinion cap (0 disables dispatch, otherwise 1)."""
        meta = self.get_dimension_metadata(run_id, BUCKET_3_ESCALATE)
        try:
            return max(0, min(1, int(meta.get("max_second_opinion_per_candidate", 1))))
        except (TypeError, ValueError):
            return 1

    def authorize_s4(self, run_id: str, *, in_tx: bool = False) -> Dict[str, int]:
        """`run --enable-s4` authorization: open the S4 sub-quota at the current bucket-3 limit.

        Idempotent; a run prepared with `enable_s4` is already authorized.
        """
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT limit_val FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
                (run_id, BUCKET_3_ESCALATE),
            ).fetchone()
            if row is None:
                raise LedgerCorruptError(f"Bucket '{BUCKET_3_ESCALATE}' missing for run '{run_id}'")
            meta = self.get_dimension_metadata(run_id, BUCKET_3_ESCALATE)
            if not meta.get("enable_s4"):
                meta["enable_s4"] = True
                meta["s4_limit"] = int(row["limit_val"])
                meta["s4_consumed"] = int(meta.get("s4_consumed") or 0)
                self._write_dimension_metadata(run_id, BUCKET_3_ESCALATE, meta)
                self.events.append_event(
                    run_id,
                    "budget_adjusted",
                    {
                        "operation": "authorize_s4",
                        "bucket_id": BUCKET_3_ESCALATE,
                        "delta": 0,
                        "s4_limit": meta["s4_limit"],
                    },
                    in_tx=True,
                )
            if not in_tx:
                self.conn.execute("COMMIT;")
            return {"s4_limit": int(meta.get("s4_limit") or 0), "s4_consumed": int(meta.get("s4_consumed") or 0)}
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def reserve_s4(self, run_id: str, reservation_key: str) -> None:
        """Reserve one bucket-3 unit for an S4 prove, enforcing the S4 gate and sub-quota (incl. in-flight)."""
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            meta = self.get_dimension_metadata(run_id, BUCKET_3_ESCALATE)
            limit = int(meta.get("s4_limit") or 0)
            consumed = int(meta.get("s4_consumed") or 0)
            active = list(meta.get("s4_active_reservations") or [])
            db_active_rows = self.conn.execute(
                "SELECT attempt_id FROM reservations WHERE run_id = ? AND dimension = ? AND state = 'reserved'",
                (run_id, BUCKET_3_ESCALATE),
            ).fetchall()
            db_active = {str(r["attempt_id"]) for r in db_active_rows}
            active = sorted(set(active) & db_active if active else db_active)
            # Only count S4-keyed active reservations (prefix `s4:`) plus anything tracked in metadata.
            s4_active = [k for k in active if k.startswith("s4:") or k in set(meta.get("s4_active_reservations") or [])]
            if not meta.get("enable_s4"):
                raise BudgetExhaustedError(
                    f"S4 sub-quota exhausted or not authorized (s4_consumed={consumed}, s4_limit={limit})",
                    bucket=BUCKET_3_ESCALATE,
                    dimension=BUCKET_3_ESCALATE,
                    details={"s4_limit": limit, "s4_consumed": consumed, "s4_reserved": len(s4_active)},
                )
            if reservation_key not in s4_active:
                if consumed + len(s4_active) >= limit:
                    raise BudgetExhaustedError(
                        f"S4 sub-quota exhausted or not authorized (s4_consumed={consumed}, s4_reserved={len(s4_active)}, s4_limit={limit})",
                        bucket=BUCKET_3_ESCALATE,
                        dimension=BUCKET_3_ESCALATE,
                        details={"s4_limit": limit, "s4_consumed": consumed, "s4_reserved": len(s4_active)},
                    )
                self._apply_reserve(run_id, BUCKET_3_ESCALATE, reservation_key, 1)
                s4_active.append(reservation_key)
                meta["s4_active_reservations"] = sorted(set(s4_active))
                self._write_dimension_metadata(run_id, BUCKET_3_ESCALATE, meta)
            self.conn.execute("COMMIT;")
        except Exception:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    def settle_s4(self, run_id: str, reservation_key: str) -> int:
        """Settle an S4 reservation and count it in `s4_consumed` in the same transaction."""
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            settled = self._apply_settle(reservation_key, 1, run_id)
            if settled:
                meta = self.get_dimension_metadata(run_id, BUCKET_3_ESCALATE)
                meta["s4_consumed"] = int(meta.get("s4_consumed") or 0) + settled
                active = list(meta.get("s4_active_reservations") or [])
                if reservation_key in active:
                    meta["s4_active_reservations"] = [k for k in active if k != reservation_key]
                self._write_dimension_metadata(run_id, BUCKET_3_ESCALATE, meta)
            self.conn.execute("COMMIT;")
            return settled
        except Exception:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    def allocate_adjudicate_pool(self, run_id: str, count: int, *, in_tx: bool = False) -> int:
        """Authorize independent incremental quota for `finalize --adjudicate` without clawing back B1/B2/B3."""
        if count <= 0:
            raise InvalidInputError("Adjudicate allocation count must be > 0")
        res = self.top_up(run_id, ADJUDICATE_POOL, count, in_tx=in_tx)
        return int(res["new_limit"])

    def calibrate_backpressure(
        self,
        run_id: str,
        completed_hunt_units: int,
        candidates_produced: int,
        pending_hunt_units: int,
        pending_verify_tasks: int,
        *,
        in_tx: bool = False,
    ) -> Dict[str, Any]:
        """Calibrate candidate density and report whether Hunt dispatch must throttle to protect Verify B2."""
        rate = float(candidates_produced) / float(max(1, completed_hunt_units))
        b2_rem = self.get_remaining(run_id, BUCKET_2_VERIFY)
        projected_new_verifies = math.ceil(pending_hunt_units * rate)
        throttle = (pending_verify_tasks + projected_new_verifies) > b2_rem and pending_verify_tasks > 0

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
                (run_id, BUCKET_2_VERIFY),
            ).fetchone()
            if row is not None:
                meta = json.loads(row["metadata_json"] or "{}")
                meta["calibrated_candidate_rate"] = round(rate, 4)
                meta["throttle_hunt"] = throttle
                self.conn.execute(
                    "UPDATE budget_dimensions SET metadata_json = ? WHERE run_id = ? AND dimension = ?",
                    (json.dumps(meta), run_id, BUCKET_2_VERIFY),
                )
            self.events.append_event(
                run_id,
                "budget_adjusted",
                {"operation": "calibrate_backpressure", "bucket_id": BUCKET_2_VERIFY, "delta": 0, "rate": round(rate, 4), "throttle_hunt": throttle},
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

        return {
            "calibrated_candidate_rate": round(rate, 4),
            "bucket_2_remaining": b2_rem,
            "projected_new_verifies": projected_new_verifies,
            "throttle_hunt": throttle,
        }

    def get_dimension_metadata(self, run_id: str, dimension: str) -> Dict[str, Any]:
        """Read one budget dimension's metadata (throttle flags, pricing knobs)."""
        row = self.conn.execute(
            "SELECT metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
            (run_id, dimension),
        ).fetchone()
        if row is None:
            return {}
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except ValueError:
            return {}
        return meta if isinstance(meta, dict) else {}

    def is_hunt_throttled(self, run_id: str) -> bool:
        """True when calibrated candidate density demands throttling Hunt dispatch (SDR21-019).

        The driver consults this each dispatch tick: while throttled, only
        Verify (bucket 2) work is claimed, protecting the Verify reservation
        from a high-candidate-rate Hunt flood until the backlog drains.
        """
        return bool(self.get_dimension_metadata(run_id, BUCKET_2_VERIFY).get("throttle_hunt"))

    def refresh_backpressure(self, run_id: str, *, in_tx: bool = False) -> bool:
        """Release Hunt throttle once queued Verify tasks have drained (or capacity covers projection).

        Returns the updated ``throttle_hunt`` flag so callers can resume Hunt
        dispatch cleanly after the Verify backlog clears instead of stalling.
        """
        meta = self.get_dimension_metadata(run_id, BUCKET_2_VERIFY)
        if not meta.get("throttle_hunt"):
            return False

        pending_verify = int(
            self.conn.execute(
                "SELECT count(*) FROM tasks WHERE run_id = ? AND bucket_id = ? "
                "AND state IN ('pending', 'claimed', 'failed')",
                (run_id, BUCKET_2_VERIFY),
            ).fetchone()[0]
        )
        pending_hunt = int(
            self.conn.execute(
                "SELECT count(*) FROM tasks WHERE run_id = ? AND bucket_id = ? "
                "AND state IN ('pending', 'claimed', 'failed')",
                (run_id, BUCKET_1_HUNT),
            ).fetchone()[0]
        )
        rate = meta.get("calibrated_candidate_rate")
        b2_rem = self.get_remaining(run_id, BUCKET_2_VERIFY)
        projected = math.ceil(pending_hunt * float(rate)) if isinstance(rate, (int, float)) and rate > 0 else 0
        should_throttle = pending_verify > 0 and (pending_verify + projected) > b2_rem
        if should_throttle:
            return True

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            meta["throttle_hunt"] = False
            self._write_dimension_metadata(run_id, BUCKET_2_VERIFY, meta)
            self.events.append_event(
                run_id,
                "budget_adjusted",
                {
                    "operation": "release_backpressure",
                    "bucket_id": BUCKET_2_VERIFY,
                    "delta": 0,
                    "throttle_hunt": False,
                    "pending_verify_tasks": pending_verify,
                    "bucket_2_remaining": b2_rem,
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
        return False

    def get_continuation_pricing(self, run_id: str) -> Dict[str, Any]:
        """Bucket-1 continuation pricing knobs (fold-rate multiplier + per-unit split cap)."""
        meta = self.get_dimension_metadata(run_id, BUCKET_1_HUNT)
        return {
            "continuation_multiplier": float(meta.get("continuation_multiplier", 1.0) or 1.0),
            "max_continuation_per_unit": meta.get("max_continuation_per_unit"),
        }

    def get_summary(self, run_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT dimension, mode, limit_val, settled, reserved, unit, metadata_json
            FROM budget_dimensions
            WHERE run_id = ?
            ORDER BY dimension
            """,
            (run_id,),
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            meta = json.loads(r["metadata_json"] or "{}") if r["metadata_json"] else {}
            out.append(
                {
                    "bucket_id": r["dimension"],
                    "dimension": r["dimension"],
                    "mode": r["mode"],
                    "limit": int(r["limit_val"]),
                    "settled": int(r["settled"]),
                    "reserved": int(r["reserved"]),
                    "remaining": max(0, int(r["limit_val"]) - int(r["settled"]) - int(r["reserved"])),
                    "unit": r["unit"],
                    "metadata": meta,
                }
            )
        return out
