"""Layer A dossier candidate-pool & per-finding record/history publication (`auditkit.app`).

Extracted from `AuditService` to keep candidate reconstruction, path-safe
directory naming, `chain-export.json` generation, and per-finding history
publication cohesive and single-purpose.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from auditkit.ledger.artifacts import ArtifactManager
from auditkit.reporting.generator import build_chain_export_doc


def collect_final_candidates(conn: Any, run_id: str) -> List[Dict[str, Any]]:
    """Reconstruct the deduplicated representative candidate pool from verify specs."""
    dedup_records: List[Dict[str, Any]] = []
    for row in conn.execute(
        """
        SELECT payload_json FROM events
        WHERE run_id = ? AND event_type = 'analysis_gap_recorded'
        ORDER BY revision
        """,
        (run_id,),
    ).fetchall():
        try:
            payload = json.loads(row["payload_json"])
        except ValueError:
            continue
        if isinstance(payload, dict) and payload.get("gap_kind") in ("candidate_deduplicated", "dedup_suggested"):
            dedup_records.append(dict(payload, event_type=str(payload["gap_kind"])))

    pool: Dict[str, Dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT spec_json FROM tasks WHERE run_id = ? AND kind = 'verify' ORDER BY task_id",
        (run_id,),
    ).fetchall():
        try:
            spec = json.loads(row["spec_json"])
        except ValueError:
            continue
        if not isinstance(spec, dict) or spec.get("second_opinion"):
            continue
        spec_input = spec.get("input") if isinstance(spec.get("input"), dict) else {}
        cand = spec_input.get("candidate")
        if not isinstance(cand, dict) or not cand.get("candidate_id"):
            continue
        cand_id = str(cand["candidate_id"])
        if cand_id in pool:
            continue
        entry = json.loads(json.dumps(cand, ensure_ascii=False))
        entry["dedup_records"] = [
            rec for rec in dedup_records
            if cand_id in (rec.get("candidate_ids") or [])
            or rec.get("representative_id") == cand_id
            or rec.get("merged_candidate_id") == cand_id
        ]
        pool[cand_id] = entry
    return [pool[cid] for cid in sorted(pool)]


def event_mentions_finding(event: Dict[str, Any], finding_id: str) -> bool:
    """Return True when a ledger event records a transition for `finding_id`."""
    if not finding_id:
        return False
    payload = event.get("payload") or {}
    if payload.get("finding_id") == finding_id:
        return True
    ids = payload.get("finding_ids")
    return isinstance(ids, list) and finding_id in ids


def safe_dossier_dir_name(finding_id: str, used: Dict[str, str]) -> str:
    """Map a finding ID to a filesystem-safe, collision-free dossier subdirectory name."""
    base = re.sub(r"[^A-Za-z0-9._-]", "_", str(finding_id)).strip("._") or "finding"
    base = base[:72]
    if used.get(base, finding_id) != finding_id:
        suffix = hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:8]
        base = f"{base[:63]}-{suffix}"
    used[base] = finding_id
    return base


def load_run_findings(run_path: Path) -> Dict[str, Dict[str, Any]]:
    """Load persisted verified + adjudicated findings keyed by `finding_id` (adjudicated wins)."""
    stored: Dict[str, Dict[str, Any]] = {}
    for pattern in ("findings/verified-*.json", "findings/adjudicated-*.json"):
        for path in sorted(Path(run_path).glob(pattern)):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    records = json.load(f)
            except (OSError, ValueError):
                continue
            for rec in records if isinstance(records, list) else []:
                fid = rec.get("finding_id") if isinstance(rec, dict) else None
                if fid:
                    stored[fid] = rec
    return stored


def build_dossier_payloads(
    art_mgr: ArtifactManager,
    run_id: str,
    findings: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    *,
    candidate_pool_kind: str,
    finding_record_kind: str,
    finding_history_kind: str,
    transition_event_types: Iterable[str],
) -> List[Tuple[str, str, bytes]]:
    """Build the layer-A dossier payloads WITHOUT publishing (`A2`).

    Returns ``(kind, relative_path, content_bytes)`` tuples for
    `candidates/final.json`, `candidates/chain-export.json`, and the
    per-finding `findings/<dir>/{record,history}.json` records, so the
    finalize pipeline can stage them into the committed generation
    directory alongside the B1/B2 deliverables.
    """
    candidates = collect_final_candidates(art_mgr.conn, run_id)
    payloads: List[Tuple[str, str, bytes]] = []
    payloads.append(
        (
            candidate_pool_kind,
            "candidates/final.json",
            json.dumps(
                {"schema_version": "2.1", "candidates": candidates},
                indent=2, sort_keys=True, ensure_ascii=False,
            ).encode("utf-8"),
        )
    )
    run_snap_row = art_mgr.conn.execute(
        "SELECT snapshot_id FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()
    chain_snap_id = str((run_snap_row["snapshot_id"] if run_snap_row else "") or "unknown")
    chain_export_doc = build_chain_export_doc(run_id, chain_snap_id, findings or candidates)
    payloads.append(
        (
            candidate_pool_kind,
            "candidates/chain-export.json",
            json.dumps(chain_export_doc, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"),
        )
    )

    t_types = set(transition_event_types)
    history_events = [e for e in events if e.get("event_type") in t_types]
    used_dirs: Dict[str, str] = {}
    for finding in findings:
        finding_id = str(finding.get("finding_id") or "")
        dir_name = safe_dossier_dir_name(finding_id, used_dirs)
        payloads.append(
            (
                finding_record_kind,
                f"findings/{dir_name}/record.json",
                json.dumps(finding, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"),
            )
        )
        history = [
            {
                "revision": e.get("revision"),
                "occurred_at": e.get("occurred_at"),
                "event_type": e.get("event_type"),
                "payload": e.get("payload") or {},
            }
            for e in history_events
            if event_mentions_finding(e, finding_id)
        ]
        payloads.append(
            (
                finding_history_kind,
                f"findings/{dir_name}/history.json",
                json.dumps(
                    {
                        "schema_version": "2.1",
                        "finding_id": finding_id,
                        "history": history,
                    },
                    indent=2, sort_keys=True, ensure_ascii=False,
                ).encode("utf-8"),
            )
        )
    return payloads


def publish_dossier_records(
    art_mgr: ArtifactManager,
    run_id: str,
    findings: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    *,
    candidate_pool_kind: str,
    finding_record_kind: str,
    finding_history_kind: str,
    transition_event_types: Iterable[str],
) -> None:
    """Direct-publish the layer-A dossier payloads (recovery path; finalize
    stages them through `build_dossier_payloads` instead)."""
    for kind, rel_path, content in build_dossier_payloads(
        art_mgr,
        run_id,
        findings,
        events,
        candidate_pool_kind=candidate_pool_kind,
        finding_record_kind=finding_record_kind,
        finding_history_kind=finding_history_kind,
        transition_event_types=transition_event_types,
    ):
        art_mgr.publish_artifact(
            run_id,
            kind,
            rel_path,
            content,
            layer="A",
        )
