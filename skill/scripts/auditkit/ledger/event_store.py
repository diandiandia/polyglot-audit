"""Single-source append-only EventStore with 16-event allowlist, 11-state FSM guard, and salvaging replay.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §7, §8 and SWR21-010, SWR21-013:
- Rejects any unregistered event type or missing required payload via `registry/events.json` (`RegistryUnregisteredError`).
- Enforces the 11-state, 24-edge Run FSM (registry `state_transitions`) on every state transition (`StateError`).
- Computes canonical SHA-256 `payload_sha256` for replay integrity checks (`LedgerCorruptError`).
- Supports `salvage_run()` (`corrupt -> salvaging -> incomplete` or `corrupt`; an interrupted salvage re-enters via `salvaging -> salvaging`) rebuilding projections cleanly
  from append-only event pages and forcing `salvaged_from_corrupt = True`.
"""

from __future__ import annotations

import datetime
import json
import sqlite3
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from auditkit.contracts.errors import (
    LedgerCorruptError,
    SnapshotDriftError,
    StateError,
    VersionMismatchError,
)
from auditkit.contracts.registry import (
    assert_registered_event,
    get_allowed_state_transitions,
)
from auditkit.contracts.schema_validator import canonical_json_sha256
from auditkit.ledger.db import SKILL_VERSION, SUPPORTED_SCHEMA_VERSIONS


def utc_now_iso() -> str:
    """Return UTC ISO-8601 timestamp."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class EventStore:
    """Append-only SQLite event store enforcing registered events and FSM transitions."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._allowed_transitions = get_allowed_state_transitions()

    def create_run(
        self,
        run_id: str,
        snapshot_id: str,
        *,
        schema_version: str = "2.1",
        skill_version: str = SKILL_VERSION,
        knowledge_version: str = "2.1.0",
        coverage_strategy: str = "exhaustive",
        enable_s4: bool = False,
        config_ref: str = "run.json",
        initial_state: str = "preparing",
        denominators: Optional[Dict[str, Any]] = None,
        emit_prepared: bool = True,
        in_tx: bool = False,
    ) -> int:
        """Create initial Run ledger row and emit `run_prepared` atomically."""
        now = utc_now_iso()
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.conn.execute(
                """
                INSERT INTO runs (
                    run_id, snapshot_id, state, schema_version, skill_version,
                    knowledge_version, coverage_strategy, enable_s4, salvaged_from_corrupt,
                    report_generation_id, config_ref, revision, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 0, ?, ?)
                """,
                (
                    run_id,
                    snapshot_id,
                    initial_state,
                    schema_version,
                    skill_version,
                    knowledge_version,
                    coverage_strategy,
                    1 if enable_s4 else 0,
                    config_ref,
                    now,
                    now,
                ),
            )
            rev = 0
            if emit_prepared:
                rev = self.append_event(
                    run_id,
                    "run_prepared",
                    {
                        "snapshot_id": snapshot_id,
                        "coverage_strategy": coverage_strategy,
                        "denominators": denominators or {"snapshot_total": 0, "plan_scoped_total": 0},
                    },
                    in_tx=True,
                )
            if not in_tx:
                self.conn.execute("COMMIT;")
            return rev
        except Exception:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

    def _next_revision_and_state(self, run_id: str) -> Tuple[int, str]:
        row = self.conn.execute(
            "SELECT revision, state FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise LedgerCorruptError(f"Run '{run_id}' does not exist in ledger")
        return int(row["revision"]) + 1, str(row["state"])

    def append_event(
        self,
        run_id: str,
        event_type: str,
        payload: Dict[str, Any],
        actor: str = "service",
        payload_version: str = "2.1",
        *,
        in_tx: bool = False,
    ) -> int:
        """Append one registered domain event and advance `runs.revision` atomically."""
        if str(payload_version) not in SUPPORTED_SCHEMA_VERSIONS:
            raise VersionMismatchError(
                f"Unsupported event payload_version '{payload_version}'; supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}"
            )
        assert_registered_event(event_type, payload)

        event_id = f"evt-{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        payload_sha = canonical_json_sha256(payload)

        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            next_rev, cur_state = self._next_revision_and_state(run_id)

            if event_type == "run_state_changed":
                from_state = str(payload.get("from_state") or "")
                to_state = str(payload.get("to_state") or "")
                if from_state != cur_state:
                    raise StateError(
                        f"State transition origin '{from_state}' does not match current run state '{cur_state}'"
                    )
                if (from_state, to_state) not in self._allowed_transitions:
                    raise StateError(
                        f"Illegal Run FSM transition '{from_state}' -> '{to_state}'",
                        details={"from_state": from_state, "to_state": to_state},
                    )
                self.conn.execute(
                    "UPDATE runs SET state = ?, revision = ?, updated_at = ? WHERE run_id = ?",
                    (to_state, next_rev, now, run_id),
                )
            else:
                self.conn.execute(
                    "UPDATE runs SET revision = ?, updated_at = ? WHERE run_id = ?",
                    (next_rev, now, run_id),
                )

            self.conn.execute(
                """
                INSERT INTO events (
                    event_id, run_id, revision, event_type, occurred_at,
                    actor, payload_version, payload_sha256, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, run_id, next_rev, event_type, now, actor, payload_version, payload_sha, payload_json),
            )

            self._apply_projection(run_id, event_type, next_rev, payload)

            if not in_tx:
                self.conn.execute("COMMIT;")
            return next_rev
        except Exception as exc:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            if isinstance(exc, sqlite3.DatabaseError):
                raise LedgerCorruptError(f"Database corruption appending '{event_type}': {exc}") from exc
            raise

    def _apply_projection(
        self,
        run_id: str,
        event_type: str,
        revision: int,
        payload: Dict[str, Any],
    ) -> None:
        """Project registered domain event effects cleanly into SQLite view tables."""
        if event_type == "recon_guard_recorded":
            guard_id = str(payload["guard_id"])
            self.conn.execute(
                """
                INSERT INTO guards (run_id, guard_id, guard_json)
                VALUES (?, ?, ?)
                ON CONFLICT(run_id, guard_id) DO UPDATE SET guard_json = excluded.guard_json
                """,
                (run_id, guard_id, json.dumps(payload, ensure_ascii=False)),
            )
        elif event_type == "half_chain_recorded":
            rec_id = str(payload["record_id"])
            kind = str(payload["half_chain_kind"])
            self.conn.execute(
                """
                INSERT INTO half_chains (run_id, record_id, kind, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(run_id, record_id) DO UPDATE SET
                    kind = excluded.kind,
                    payload_json = excluded.payload_json
                """,
                (run_id, rec_id, kind, json.dumps(payload, ensure_ascii=False)),
            )
        elif event_type == "chain_connected":
            conn_id = str(payload["connection_id"])
            self.conn.execute(
                """
                INSERT INTO connections (run_id, connection_id, frontier_id, probe_id, status, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, connection_id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json
                """,
                (
                    run_id,
                    conn_id,
                    str(payload["frontier_id"]),
                    str(payload["probe_id"]),
                    str(payload["status"]),
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
        elif event_type == "analysis_gap_recorded":
            self.conn.execute(
                """
                INSERT INTO analysis_gaps (run_id, gap_kind, reason, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(payload["gap_kind"]),
                    str(payload["reason"]),
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
        elif event_type in ("finding_adjudicated", "rating_adjusted"):
            fid = str(payload["finding_id"])
            existing = self.conn.execute(
                "SELECT finding_json FROM findings WHERE run_id = ? AND finding_id = ?",
                (run_id, fid),
            ).fetchone()
            doc = json.loads(existing["finding_json"]) if existing else {}
            if isinstance(payload.get("finding"), dict):
                doc = dict(payload["finding"])
            elif event_type == "rating_adjusted" and isinstance(doc, dict):
                rating = dict(doc.get("rating") or {})
                rating["final_severity"] = payload.get("to_severity")
                rating["final_urgency"] = payload.get("final_urgency")
                doc["rating"] = rating
            verdict = str(doc.get("verdict") or payload.get("verdict") or "unverified")
            ev_lvl = str(doc.get("evidence_level") or payload.get("evidence_level") or "E1")
            fp_digest = str(
                (doc.get("fingerprint") or {}).get("digest") or payload.get("fingerprint_digest") or ""
            )
            self.conn.execute(
                """
                INSERT INTO findings (run_id, finding_id, verdict, evidence_level, fingerprint_digest, finding_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, finding_id) DO UPDATE SET
                    verdict = excluded.verdict,
                    evidence_level = excluded.evidence_level,
                    fingerprint_digest = excluded.fingerprint_digest,
                    finding_json = excluded.finding_json
                """,
                (run_id, fid, verdict, ev_lvl, fp_digest, json.dumps(doc, ensure_ascii=False)),
            )
        elif event_type == "gate_evaluated":
            gate_id = str(payload["gate_id"])
            rev = int(payload.get("revision", revision))
            status = str(payload["status"])
            self.conn.execute(
                """
                INSERT INTO gate_results (run_id, gate_id, revision, status, result_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(run_id, gate_id, revision) DO UPDATE SET
                    status = excluded.status,
                    result_json = excluded.result_json
                """,
                (run_id, gate_id, rev, status, json.dumps(payload, ensure_ascii=False)),
            )

    def transition_state(
        self,
        run_id: str,
        to_state: str,
        reason: str,
        *,
        actor: str = "service",
        extra: Optional[Dict[str, Any]] = None,
        in_tx: bool = False,
    ) -> int:
        """Transition Run state atomically via `run_state_changed`, enforcing the 11-state / 24-edge FSM."""
        row = self.conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise LedgerCorruptError(f"Run '{run_id}' does not exist")
        from_state = str(row["state"])
        if (from_state, to_state) not in self._allowed_transitions:
            raise StateError(
                f"Illegal Run transition '{from_state}' -> '{to_state}'",
                details={"run_id": run_id, "from_state": from_state, "to_state": to_state},
            )
        payload: Dict[str, Any] = {
            "from_state": from_state,
            "to_state": to_state,
            "reason": reason,
        }
        if extra:
            payload.update(extra)
        return self.append_event(run_id, "run_state_changed", payload, actor=actor, in_tx=in_tx)

    def get_events(self, run_id: str, from_rev: int = 1) -> List[Dict[str, Any]]:
        """Read ordered event history for `run_id`, verifying schema registration and canonical SHA-256."""
        try:
            rows = self.conn.execute(
                """
                SELECT event_id, revision, event_type, occurred_at, actor,
                       payload_version, payload_sha256, payload_json
                FROM events
                WHERE run_id = ? AND revision >= ?
                ORDER BY revision ASC
                """,
                (run_id, from_rev),
            ).fetchall()
        except sqlite3.DatabaseError as exc:
            raise LedgerCorruptError(f"Failed reading events for run '{run_id}': {exc}") from exc

        events: List[Dict[str, Any]] = []
        for r in rows:
            ev_type = str(r["event_type"])
            assert_registered_event(ev_type)
            payload_ver = str(r["payload_version"] or "")
            if payload_ver not in SUPPORTED_SCHEMA_VERSIONS:
                raise VersionMismatchError(
                    f"Unsupported event payload_version '{payload_ver}' on revision {r['revision']}; "
                    f"supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}. Silent migration is forbidden",
                    details={"run_id": run_id, "revision": int(r["revision"]), "payload_version": payload_ver},
                )
            try:
                payload = json.loads(r["payload_json"])
            except json.JSONDecodeError as exc:
                raise LedgerCorruptError(f"Corrupt JSON payload in event {r['event_id']}: {exc}") from exc
            stored_sha = str(r["payload_sha256"] or "")
            if stored_sha and stored_sha != canonical_json_sha256(payload):
                raise LedgerCorruptError(
                    f"Tampered/corrupt event payload digest on revision {r['revision']} ({ev_type})"
                )
            events.append(
                {
                    "event_id": r["event_id"],
                    "revision": int(r["revision"]),
                    "event_type": ev_type,
                    "occurred_at": r["occurred_at"],
                    "actor": r["actor"],
                    "payload_version": r["payload_version"],
                    "payload": payload,
                }
            )
        return events

    def replay_events(self, run_id: str) -> Dict[str, Any]:
        """Replay ordered append-only events from revision 1 and derive clean projected state."""
        events = self.get_events(run_id, from_rev=1)
        if not events:
            row = self.conn.execute("SELECT run_id, state, revision FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None:
                raise LedgerCorruptError(f"Run '{run_id}' not found")

        state: Dict[str, Any] = {
            "run_id": run_id,
            "revision": 0,
            "state": "preparing",
            "salvaged_from_corrupt": False,
            "state_history": [],
            "guards": {},
            "half_chains": {},
            "connections": {},
            "findings": {},
            "analysis_gaps": [],
            "gate_results": {},
            "artifacts": [],
            "tasks": {},
            "attempts": {},
            "budgets": {},
            "budgets_meta": {},
            "budget_settled": {},
            "budget_reserved": {},
        }

        expected_rev = 1
        for ev in events:
            rev = ev["revision"]
            if rev != expected_rev:
                raise LedgerCorruptError(
                    f"Event sequence gap on run '{run_id}': expected revision {expected_rev}, found {rev}"
                )
            expected_rev += 1
            ev_type = ev["event_type"]
            p = ev["payload"]
            state["revision"] = rev

            if ev_type == "run_prepared":
                state["snapshot_id"] = p.get("snapshot_id")
                state["coverage_strategy"] = p.get("coverage_strategy")
                state["denominators"] = p.get("denominators")
            elif ev_type == "run_state_changed":
                to_s = str(p["to_state"])
                state["state"] = to_s
                state["state_history"].append(p)
                if to_s == "salvaging" or p.get("reason") == "salvaged_from_corrupt":
                    state["salvaged_from_corrupt"] = True
            elif ev_type == "budget_adjusted":
                b_id = str(p["bucket_id"])
                delta = int(p["delta"])
                cur = state["budgets"].get(b_id, 0)
                state["budgets"][b_id] = cur + delta
                meta = state["budgets_meta"].setdefault(b_id, {})
                op = str(p.get("operation") or "")
                if op == "authorize_s4":
                    meta["enable_s4"] = True
                    meta["s4_limit"] = int(p.get("s4_limit") or state["budgets"].get(b_id, 0))
                elif op in ("top_up", "cede_b2_to_b3") and b_id == "bucket_3_escalate" and meta.get("enable_s4"):
                    meta["s4_limit"] = int(meta.get("s4_limit") or 0) + delta
                elif op == "calibrate_backpressure":
                    if "rate" in p:
                        meta["calibrated_candidate_rate"] = p.get("rate")
                    if "throttle_hunt" in p:
                        meta["throttle_hunt"] = bool(p.get("throttle_hunt"))
                elif op == "release_backpressure":
                    meta["throttle_hunt"] = False
            elif ev_type == "task_enqueued":
                tid = str(p["task_id"])
                state["tasks"][tid] = {"state": "pending", **p}
            elif ev_type == "attempt_claimed":
                tid = str(p["task_id"])
                aid = str(p.get("attempt_id") or "")
                bucket_id = str(p.get("bucket_id") or (state["tasks"].get(tid) or {}).get("bucket_id") or "bucket_1_hunt")
                amt = int(p.get("reserve_amount", 1) or 1)
                for prev_att in state["attempts"].values():
                    if prev_att.get("task_id") == tid and prev_att.get("status") in ("claimed", "running"):
                        prev_att["status"] = "superseded"
                        pb = str(prev_att.get("bucket_id") or bucket_id)
                        pamt = int(prev_att.get("amount", 1) or 1)
                        state["budget_reserved"][pb] = max(0, state["budget_reserved"].get(pb, 0) - pamt)
                if aid:
                    state["attempts"][aid] = {
                        "task_id": tid,
                        "generation": p.get("generation"),
                        "mode": p.get("mode", "driver"),
                        "status": "claimed",
                        "bucket_id": bucket_id,
                        "amount": amt,
                    }
                    state["budget_reserved"][bucket_id] = state["budget_reserved"].get(bucket_id, 0) + amt
                if tid in state["tasks"]:
                    state["tasks"][tid]["state"] = "claimed"
                    state["tasks"][tid]["generation"] = p.get("generation")
            elif ev_type == "attempt_submitted":
                tid = str(p["task_id"])
                aid = str(p.get("attempt_id") or "")
                att = state["attempts"].get(aid)
                if att and att.get("status") != "submitted":
                    att["status"] = "submitted"
                    b_id = str(att.get("bucket_id") or (state["tasks"].get(tid) or {}).get("bucket_id") or "bucket_1_hunt")
                    amt = int(att.get("amount", 1) or 1)
                    state["budget_reserved"][b_id] = max(0, state["budget_reserved"].get(b_id, 0) - amt)
                    state["budget_settled"][b_id] = state["budget_settled"].get(b_id, 0) + amt
                if tid in state["tasks"]:
                    state["tasks"][tid]["state"] = "done"
            elif ev_type == "attempt_failed":
                tid = str(p["task_id"])
                aid = str(p.get("attempt_id") or "")
                att = state["attempts"].get(aid)
                is_conflict = str(p.get("error_code") or "") == "CONTENT_CONFLICT"
                if att and att.get("status") != "submitted" and not is_conflict:
                    att["status"] = "failed"
                    b_id = str(att.get("bucket_id") or (state["tasks"].get(tid) or {}).get("bucket_id") or "bucket_1_hunt")
                    amt = int(att.get("amount", 1) or 1)
                    state["budget_reserved"][b_id] = max(0, state["budget_reserved"].get(b_id, 0) - amt)
                    if p.get("quarantined"):
                        state["budget_settled"][b_id] = state["budget_settled"].get(b_id, 0) + amt
                if tid in state["tasks"] and state["tasks"][tid].get("state") != "done":
                    state["tasks"][tid]["state"] = "quarantined" if p.get("quarantined") else (
                        "failed" if p.get("retryable", True) else "quarantined"
                    )
            elif ev_type == "attempt_released":
                tid = str(p["task_id"])
                aid = str(p.get("attempt_id") or "")
                att = state["attempts"].get(aid)
                if att and att.get("status") != "submitted":
                    att["status"] = "expired"
                    b_id = str(att.get("bucket_id") or (state["tasks"].get(tid) or {}).get("bucket_id") or "bucket_1_hunt")
                    amt = int(att.get("amount", 1) or 1)
                    state["budget_reserved"][b_id] = max(0, state["budget_reserved"].get(b_id, 0) - amt)
                if tid in state["tasks"] and state["tasks"][tid].get("state") not in ("done", "quarantined"):
                    state["tasks"][tid]["state"] = "pending"
            elif ev_type == "recon_guard_recorded":
                state["guards"][str(p["guard_id"])] = p
            elif ev_type == "half_chain_recorded":
                state["half_chains"][str(p["record_id"])] = p
            elif ev_type == "chain_connected":
                state["connections"][str(p["connection_id"])] = p
            elif ev_type == "analysis_gap_recorded":
                state["analysis_gaps"].append(p)
            elif ev_type == "finding_adjudicated":
                fid = str(p["finding_id"])
                state["findings"][fid] = json.loads(json.dumps(p, ensure_ascii=False))
            elif ev_type == "rating_adjusted":
                fid = str(p["finding_id"])
                entry = state["findings"].setdefault(fid, {"finding_id": fid})
                target = entry["finding"] if isinstance(entry.get("finding"), dict) else entry
                rating = dict(target.get("rating") or {})
                if p.get("to_severity") is not None:
                    rating["final_severity"] = p.get("to_severity")
                if p.get("final_urgency") is not None:
                    rating["final_urgency"] = p.get("final_urgency")
                target["rating"] = rating
                entry.update(p)
            elif ev_type == "artifact_published":
                state["artifacts"].append(p)
            elif ev_type == "gate_evaluated":
                state["gate_results"][str(p["gate_id"])] = p

        return state

    def salvage_run(
        self,
        run_id: str,
        *,
        manifest_verifier: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """Recover a `corrupt` run via `salvaging -> incomplete`, rebuilding projections from events.

        If event log pages are damaged/unreadable or snapshot integrity fails, marks run terminal `corrupt`
        and raises `LedgerCorruptError` / `SnapshotDriftError`.
        Always flags `salvaged_from_corrupt = 1` so G3 blocks `complete`.
        """
        row = self.conn.execute("SELECT state, revision FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise LedgerCorruptError(f"Run '{run_id}' does not exist")
        if str(row["state"]) not in ("corrupt", "salvaging"):
            raise StateError(
                f"salvage_run requires state 'corrupt' (or 'salvaging' after an interrupted salvage), found '{row['state']}'",
                details={"run_id": run_id, "state": row["state"]},
            )

        # Validate event log pages before projection rebuild
        try:
            integrity_row = self.conn.execute("PRAGMA quick_check;").fetchone()
            if not integrity_row or str(integrity_row[0]).lower() != "ok":
                raise LedgerCorruptError("SQLite pages failed quick_check")
            replayed = self.replay_events(run_id)
        except LedgerCorruptError:
            raise
        except sqlite3.DatabaseError as exc:
            raise LedgerCorruptError(f"Event pages corrupt and unrecoverable: {exc}") from exc

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.transition_state(run_id, "salvaging", "resume --salvage replay started", in_tx=True)
            if manifest_verifier is not None:
                try:
                    manifest_verifier()
                except (SnapshotDriftError, LedgerCorruptError) as exc:
                    self.transition_state(run_id, "corrupt", f"Snapshot hash check failed during salvage: {exc}", in_tx=True)
                    self.conn.execute("COMMIT;")
                    raise LedgerCorruptError(f"Salvage aborted; snapshot verification failed: {exc}") from exc

            # Rebuild projected tables deterministically from events
            for tbl in ("guards", "half_chains", "connections", "analysis_gaps", "gate_results", "findings"):
                self.conn.execute(f"DELETE FROM {tbl} WHERE run_id = ?", (run_id,))

            for _gid, gdoc in replayed["guards"].items():
                self._apply_projection(run_id, "recon_guard_recorded", replayed["revision"], gdoc)
            for _rid, hc in replayed["half_chains"].items():
                self._apply_projection(run_id, "half_chain_recorded", replayed["revision"], hc)
            for _cid, conn_doc in replayed["connections"].items():
                self._apply_projection(run_id, "chain_connected", replayed["revision"], conn_doc)
            for gap in replayed["analysis_gaps"]:
                self._apply_projection(run_id, "analysis_gap_recorded", replayed["revision"], gap)
            for _fid, fdoc in replayed["findings"].items():
                self._apply_projection(run_id, "finding_adjudicated", replayed["revision"], fdoc)
            for _g_id, gres in replayed["gate_results"].items():
                self._apply_projection(run_id, "gate_evaluated", int(gres.get("revision", replayed["revision"])), gres)
            for tid, tstate in replayed["tasks"].items():
                self.conn.execute(
                    "UPDATE tasks SET state = ?, generation = COALESCE(?, generation) WHERE run_id = ? AND task_id = ?",
                    (tstate.get("state", "pending"), tstate.get("generation"), run_id, tid),
                )
            for aid, astate in replayed.get("attempts", {}).items():
                self.conn.execute(
                    "UPDATE attempts SET status = ? WHERE attempt_id = ?",
                    (astate.get("status", "claimed"), aid),
                )
            for b_id, lim in replayed.get("budgets", {}).items():
                settled_val = int(replayed.get("budget_settled", {}).get(b_id, 0))
                reserved_val = int(replayed.get("budget_reserved", {}).get(b_id, 0))
                replayed_meta = replayed.get("budgets_meta", {}).get(b_id) or {}
                existing_b = self.conn.execute(
                    "SELECT metadata_json FROM budget_dimensions WHERE run_id = ? AND dimension = ?",
                    (run_id, b_id),
                ).fetchone()
                if existing_b is not None:
                    try:
                        merged_meta = json.loads(existing_b["metadata_json"] or "{}")
                    except ValueError:
                        merged_meta = {}
                    if not isinstance(merged_meta, dict):
                        merged_meta = {}
                    merged_meta.update(replayed_meta)
                    self.conn.execute(
                        """
                        UPDATE budget_dimensions
                        SET limit_val = ?, settled = ?, reserved = ?, metadata_json = ?
                        WHERE run_id = ? AND dimension = ?
                        """,
                        (int(lim), settled_val, reserved_val, json.dumps(merged_meta), run_id, b_id),
                    )
                else:
                    # v2.1 boundary (2026-12-15 review): `budget_adjusted`
                    # payloads carry no `mode` field, so the original policy
                    # is not event-sourced; every v2.1 bucket initializes as
                    # 'enforced' (see BudgetLedger.init_three_buckets). If a
                    # non-enforced mode is ever introduced, extend the
                    # `budget_adjusted` payload FIRST so salvage can replay it.
                    self.conn.execute(
                        """
                        INSERT INTO budget_dimensions (run_id, dimension, mode, limit_val, settled, reserved, unit, metadata_json)
                        VALUES (?, ?, 'enforced', ?, ?, ?, 'tasks', ?)
                        """,
                        (run_id, b_id, int(lim), settled_val, reserved_val, json.dumps(replayed_meta)),
                    )
            if (replayed.get("budgets_meta", {}).get("bucket_3_escalate") or {}).get("enable_s4"):
                self.conn.execute("UPDATE runs SET enable_s4 = 1 WHERE run_id = ?", (run_id,))

            self.conn.execute("UPDATE runs SET salvaged_from_corrupt = 1 WHERE run_id = ?", (run_id,))
            self.transition_state(
                run_id,
                "incomplete",
                "salvaged_from_corrupt",
                extra={"salvaged_from_corrupt": True},
                in_tx=True,
            )
            self.conn.execute("COMMIT;")
            replayed["salvaged_from_corrupt"] = True
            replayed["state"] = "incomplete"
            return replayed
        except Exception:
            try:
                self.conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
