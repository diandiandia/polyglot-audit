"""Optional S4 OS-sandboxed dynamic proof orchestration (`auditkit.app`).

Extracted from `AuditService` to isolate S4 Bucket-3 sub-quota authorization,
reservation/settlement, `ProveRunner` invocation, and `E2 -> E3` ledger events.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from auditkit.analysis.prover import ProveRunner
from auditkit.analysis.verifier import SECOND_OPINION_SEVERITIES
from auditkit.contracts.errors import BudgetExhaustedError, SandboxUnavailableError
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import BUCKET_3_ESCALATE, BudgetLedger
from auditkit.ledger.event_store import EventStore


def execute_s4_prove_if_enabled(
    conn: Any,
    run_path: Path,
    run_id: str,
    *,
    sandbox_cfg: Optional[Dict[str, Any]] = None,
    findings_by_id: Dict[str, Dict[str, Any]],
    record_gap_fn: Callable[..., Any],
    finding_adjudicated_event: str,
) -> List[Dict[str, Any]]:
    """Run optional S4 dynamic verification via `ProveRunner` under Bucket 3 (`SWR21-021`)."""
    ledger = BudgetLedger(conn)
    store = EventStore(conn)
    art_mgr = ArtifactManager(run_path, conn)
    runner = ProveRunner()
    outcomes: List[Dict[str, Any]] = []
    ledger.authorize_s4(run_id)
    for fid, finding in sorted(findings_by_id.items()):
        if finding.get("verdict") != "confirmed" or finding.get("evidence_level") != "E2":
            continue
        rating = finding.get("rating") or {}
        sev = str(rating.get("final_severity") or rating.get("calculated_severity") or "")
        if sev not in SECOND_OPINION_SEVERITIES:
            continue
        if ledger.get_remaining(run_id, BUCKET_3_ESCALATE) <= 0:
            break
        res_key = f"s4:{run_id}:{fid}"
        try:
            ledger.reserve_s4(run_id, res_key)
        except BudgetExhaustedError:
            break
        cfg_copy = dict(sandbox_cfg or {})
        cmd = cfg_copy.pop("command", None)
        exec_fn = cfg_copy.pop("executor", None)
        try:
            upgraded = runner.execute(
                finding,
                cfg_copy,
                run_dir=run_path,
                target_dir=run_path / "snapshot",
                command=cmd,
                executor=exec_fn,
            )
        except SandboxUnavailableError as exc:
            ledger.release(res_key, run_id=run_id)
            record_gap_fn(
                store,
                run_id,
                "s4_sandbox_unavailable",
                str(exc),
                finding_id=fid,
            )
            outcomes.append({"finding_id": fid, "status": "sandbox_unavailable", "evidence_level": "E2"})
            continue
        except Exception as exc:
            ledger.release(res_key, run_id=run_id)
            record_gap_fn(store, run_id, "s4_prove_failed", str(exc), finding_id=fid)
            outcomes.append({"finding_id": fid, "status": "failed", "evidence_level": "E2"})
            continue

        ledger.settle_s4(run_id, res_key)
        prove_rec = upgraded.get("prove_record") or {}
        pid = str(prove_rec.get("prove_id") or f"prove-{fid}")
        reproduced = bool(upgraded.get("reproduced"))
        upgraded_finding = upgraded.get("finding") or finding
        if not reproduced:
            record_gap_fn(
                store,
                run_id,
                "s4_not_reproduced",
                "S4 sandbox run did not reproduce exploit; finding remains E2",
                finding_id=fid,
            )
            outcomes.append({
                "finding_id": fid,
                "status": "not_reproduced",
                "evidence_level": str(upgraded_finding.get("evidence_level") or "E2"),
                "prove_id": pid,
            })
            continue
        safe_fid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(fid)).strip("._") or "finding"
        art_mgr.publish_artifact(
            run_id,
            "prove",
            f"findings/adjudicated-s4-{safe_fid}.json",
            json.dumps([upgraded_finding], sort_keys=True, ensure_ascii=False).encode("utf-8"),
        )
        fp_raw = upgraded_finding.get("fingerprint") or finding.get("fingerprint")
        fp_digest = fp_raw.get("digest", "") if isinstance(fp_raw, dict) else str(fp_raw or "")
        store.append_event(
            run_id,
            finding_adjudicated_event,
            {
                "finding_id": fid,
                "verdict": "confirmed",
                "evidence_level": str(upgraded_finding.get("evidence_level") or "E3"),
                "fingerprint_digest": fp_digest,
                "prove_id": pid,
                "prove_record": prove_rec,
            },
        )
        outcomes.append({
            "finding_id": fid,
            "status": "proved",
            "evidence_level": str(upgraded_finding.get("evidence_level") or "E3"),
            "prove_id": pid,
        })
    return outcomes
