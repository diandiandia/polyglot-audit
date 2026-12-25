"""Extracted `prepare()` orchestration flow (`auditkit.app`).

Pure refactor from `service.py` (no behavior or signature changes).
Called by `AuditService.prepare(...)` as a thin facade delegation.
Zero third-party dependencies; never imports `sqlite3` or `service.py`.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from auditkit.analysis.rating import RatingEngine
from auditkit.analysis.verifier import Verifier
from auditkit.app import pipeline_ops, prepare_ops
from auditkit.contracts.errors import (
    GateFailedError,
    InvalidInputError,
    LedgerCorruptError,
    SnapshotDriftError,
)
from auditkit.contracts.gates import GateEngine
from auditkit.contracts.schema_validator import SchemaValidator, load_schema
from auditkit.hosts.capabilities import Capability
from auditkit.inventory.components import (
    DEFAULT_COMPONENT,
    component_roots,
    detect_components,
)
from auditkit.inventory.languages import (
    detect_jvm_build_evidence_files,
    detect_language,
)
from auditkit.inventory.reconcile import reconcile as reconcile_inventory
from auditkit.inventory.rules import ExclusionRules
from auditkit.inventory.slicer import plan_run
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.budget import (
    BUCKET_1_HUNT,
    BUCKET_2_VERIFY,
    BUCKET_3_ESCALATE,
    BudgetLedger,
)
from auditkit.ledger.db import SKILL_VERSION, get_db_connection, init_database
from auditkit.ledger.event_store import EventStore, utc_now_iso
from auditkit.ledger.locks import RunLock
from auditkit.ledger.task_queue import TaskQueue
from auditkit.snapshot.collector import Collector, SnapshotCollector
from auditkit.snapshot.paths import validate_three_roots

RECON_TASK_PRIORITY = 40
RECON_TASK_KEY = "recon:baseline"
VERIFY_TASK_PRIORITY = pipeline_ops.VERIFY_TASK_PRIORITY
RUN_METADATA_ARTIFACT_KIND = "run_metadata"
PLAN_ARTIFACT_KIND = "plan"
INVENTORY_SUMMARY_ARTIFACT_KIND = "inventory_summary"
PREPARE_IN_PROGRESS_MARKER = prepare_ops.PREPARE_IN_PROGRESS_MARKER
CANDIDATE_RATE_PRIOR = prepare_ops.CANDIDATE_RATE_PRIOR
ESCALATE_RATE_PRIOR = prepare_ops.ESCALATE_RATE_PRIOR
_hunt_dispatch_priority = pipeline_ops.hunt_dispatch_priority


def run_prepare(
    svc,
    target_dir: str,
    run_dir: str,
    config: Dict[str, Any],
    *,
    snapshot_from: Optional[str] = None,
    link_prior_run: Optional[str] = None,
) -> Dict[str, Any]:
    """Initialize new audit run with frozen/mounted snapshot, S0 plan, 3 isolated buckets, and G0 gate."""
    cfg = json.loads(json.dumps(config, ensure_ascii=False)) if isinstance(config, dict) else {}
    if snapshot_from is not None:
        if cfg.get("snapshot_from") and os.path.realpath(cfg["snapshot_from"]) != os.path.realpath(snapshot_from):
            raise InvalidInputError("--snapshot-from conflicts with config.snapshot_from")
        cfg["snapshot_from"] = str(snapshot_from)
    if link_prior_run is not None:
        if cfg.get("link_prior_run") and os.path.realpath(cfg["link_prior_run"]) != os.path.realpath(link_prior_run):
            raise InvalidInputError("--link-prior-run conflicts with config.link_prior_run")
        cfg["link_prior_run"] = str(link_prior_run)

    if svc._run_config_validator is None:
        svc._run_config_validator = SchemaValidator(load_schema("run_config", svc.schemas_dir))
    svc._run_config_validator.validate_or_raise(cfg)

    target_path, _skill_path, run_path = validate_three_roots(target_dir, str(svc.skill_dir), run_dir)
    cfg_target_raw = cfg.get("target")
    if cfg_target_raw and os.path.realpath(str(cfg_target_raw)) != str(target_path):
        raise InvalidInputError(
            f"config.target ({cfg_target_raw}) does not match target_dir ({target_path})"
        )

    cap = Capability("safety_check", "2.1")
    cap.verify_safety_policy(cfg.get("safety_acceptance", {}))

    if "framework_packs" in cfg:
        cfg["framework_packs"] = svc._resolve_framework_packs(cfg, target_path)

    marker_path = run_path / PREPARE_IN_PROGRESS_MARKER
    if run_path.exists() and any(run_path.iterdir()):
        if not marker_path.is_file():
            raise LedgerCorruptError(f"Run directory already exists and is non-empty: {run_path}")
        # RUN-LESSONS 4run L6: a crash mid-prepare used to leave a poisoned
        # half-dossier that blocked every retry behind an opaque non-empty
        # refusal. Only discard after safety/pack validation passes so an
        # unapproved prepare call cannot wipe an interrupted corpse dir.
        svc._discard_interrupted_prepare(run_path)

    knowledge_catalog = svc._knowledge_catalog(packs=list(cfg.get("framework_packs") or []))

    effective_snapshot_from = cfg.get("snapshot_from")
    effective_link_prior = cfg.get("link_prior_run")
    enable_s4 = bool(cfg.get("enable_s4", False))
    coverage_strategy = str(cfg.get("coverage_strategy") or "exhaustive")

    run_path.mkdir(parents=True, exist_ok=True)
    marker_path.write_text(
        json.dumps({"pid": os.getpid(), "started_at": utc_now_iso()}), encoding="utf-8"
    )
    with RunLock(run_path, lock_kind="short", command="prepare"):
        db_path = run_path / "events.db"
        init_database(db_path)
        conn = get_db_connection(db_path)
        try:
            run_id = f"run-{uuid.uuid4().hex[:8]}"
            now = utc_now_iso()
            exclusion_rules = ExclusionRules(
                user_includes=cfg.get("scope", {}).get("include"),
                user_excludes=cfg.get("scope", {}).get("exclude"),
            )
            snapshot_dest = run_path / "snapshot"

            if effective_snapshot_from:
                manifest = Collector().mount_shared(effective_snapshot_from, run_path)
                mount_info = manifest.mount_info or {}
                mount_mode = str(mount_info.get("mode") or "copy")
                mount_verified = bool(mount_info.get("readonly_verified", mount_mode in ("reflink", "copy")))
                component_labels = detect_components(manifest.files, snapshot_dest)
                for entry in manifest.files:
                    entry.setdefault("component", component_labels.get(entry["path"], DEFAULT_COMPONENT))
            else:
                collector = SnapshotCollector(
                    target_dir=target_path,
                    snapshot_dest_dir=snapshot_dest,
                    is_excluded_fn=exclusion_rules.evaluate,
                    language_detector_fn=lambda p, b: (detect_language(p, b), "default"),
                    knowledge_dir=svc.knowledge_dir,
                )
                manifest = collector.collect()
                mount_mode = "fresh"
                mount_verified = True
                component_labels = detect_components(manifest.files, snapshot_dest)
                for entry in manifest.files:
                    entry["component"] = component_labels.get(entry["path"], DEFAULT_COMPONENT)
                manifest.save_json(str(snapshot_dest / "manifest.json"))

            snapshot_id = manifest.snapshot_id
            linked_prior_chains: List[Dict[str, Any]] = []

            def _ingest_prior_chains(chain_doc: Dict[str, Any]) -> List[Dict[str, Any]]:
                # SDR21-030 / SD §4.2 XL: the prior chains themselves are
                # the external evidence ingested into this run -- each
                # becomes a candidate record annotated with prior_run_ref
                # and is dispatched as an independent verify:prior task
                # (initial E1, promoted only by this run's verifier).
                prior_items = [
                    dict(x)
                    for x in (chain_doc.get("chains") or chain_doc.get("findings") or [])
                    if isinstance(x, dict)
                ]
                return RatingEngine.link_prior_run_chains(
                    prior_items, chain_doc, current_snapshot_id=snapshot_id
                )

            if effective_link_prior:
                prior_p = Path(os.path.realpath(effective_link_prior))
                if prior_p.is_file():
                    chain_doc = json.loads(prior_p.read_text(encoding="utf-8"))
                    linked_prior_chains = _ingest_prior_chains(chain_doc)
                else:
                    prior_manifest_path = prior_p / "snapshot" / "manifest.json"
                    if not prior_manifest_path.is_file():
                        raise InvalidInputError(f"Prior run snapshot manifest not found at '{prior_manifest_path}'")
                    prior_snap_id = json.loads(prior_manifest_path.read_text(encoding="utf-8")).get("snapshot_id")
                    if prior_snap_id and prior_snap_id != snapshot_id:
                        raise SnapshotDriftError(
                            f"--link-prior-run snapshot_id '{prior_snap_id}' does not match '{snapshot_id}'",
                            details={"prior_snapshot_id": prior_snap_id, "snapshot_id": snapshot_id},
                        )
                    prior_chains_found = False
                    prior_db = prior_p / "events.db"
                    if prior_db.is_file():
                        try:
                            from auditkit.ledger.db import get_readonly_connection
                            with contextlib.closing(get_readonly_connection(prior_db)) as pconn:
                                prow = pconn.execute(
                                    "SELECT report_generation_id FROM runs ORDER BY created_at DESC LIMIT 1"
                                ).fetchone()
                                if prow and int(prow["report_generation_id"] or 0) > 0:
                                    pgen = f"gen-{int(prow['report_generation_id']):08d}"
                                    for rel_chain in ("candidates/chain-export.json", "report/chains.json", "chain-export.json"):
                                        cp = prior_p / "report" / "generations" / pgen / rel_chain
                                        if cp.is_file():
                                            chain_doc = json.loads(cp.read_text(encoding="utf-8"))
                                            linked_prior_chains = _ingest_prior_chains(chain_doc)
                                            prior_chains_found = True
                                            break
                        except (OSError, ValueError, sqlite3.DatabaseError):
                            pass
                    if not prior_chains_found:
                        for rel_chain in ("candidates/chain-export.json", "report/chains.json", "chain-export.json"):
                            cp = prior_p / rel_chain
                            if cp.is_file():
                                chain_doc = json.loads(cp.read_text(encoding="utf-8"))
                                linked_prior_chains = _ingest_prior_chains(chain_doc)
                                break

            component_root_records = component_roots([f["path"] for f in manifest.files])
            default_component_files = sum(1 for e in manifest.files if e.get("component") == DEFAULT_COMPONENT)
            cap_map, probe_caps = svc._build_capability_map_and_probes(probe_cli=False)
            # SWR21-008 wiring: app creates the hosts-side probe executor
            # (the only package allowed to spawn probe subprocesses) and
            # injects it into inventory's planner -- inventory never
            # imports hosts (SD §3.3 DAG). Without ctags/javac installed
            # the executor refuses and planning degrades honestly to
            # heuristic_regex.
            from auditkit.hosts.probes import build_syntax_executor

            tool_executor = None
            try:
                tool_executor = build_syntax_executor(snapshot_root=str(snapshot_dest))
            except Exception:
                tool_executor = None
            plan_out = plan_run(
                manifest,
                probe_caps,
                knowledge_catalog,
                strategy=coverage_strategy,
                scope=cfg.get("scope"),
                buckets=cfg.get("budgets"),
                snapshot_root=str(snapshot_dest),
                context_window_tokens=cfg.get("context_window_tokens"),
                tool_executor=tool_executor,
            )
            units = list(plan_out["units"])
            dispatch_units = [u for u in units if u.get("disposition", "deep_audit") != "inventory_only"]
            plan_denoms = dict(plan_out["denominators"])
            recon_unit = svc._build_recon_unit(units, snapshot_id)
            mf_widths = {
                str(f.get("path") or ""): (int(f.get("bytes") or 0), max(1, int(f.get("line_count") or 1)))
                for f in (manifest.files or [])
                if isinstance(f, dict) and f.get("path")
            }
            est_recon_chars = svc._estimate_range_chars(recon_unit.get("ranges"), mf_widths)
            cont_budget_chars = max(
                512,
                int(cfg.get("packet_continuation_budget_chars", svc.PACKET_CONTINUATION_BUDGET_CHARS)),
            )
            est_recon_tasks = 1 + max(0, math.ceil(est_recon_chars / cont_budget_chars))
            # Hunt fan-out estimate (`RUN-LESSONS sf-002`): packets each hunt unit
            # will need under the effective packet cap, so mid-run continuation
            # explosions are visible at prepare time instead of after a pause.
            packet_max_chars = svc._effective_packet_max_chars(cfg)
            eff_code_chars = max(1024, packet_max_chars - 4000)
            est_hunt_packets = sum(
                max(1, math.ceil(svc._estimate_range_chars(u.get("ranges"), mf_widths) / eff_code_chars))
                for u in dispatch_units
            )

            skill_version = svc._read_skill_version()
            knowledge_version = svc._read_knowledge_version()
            event_store = EventStore(conn)
            event_store.create_run(
                run_id,
                snapshot_id,
                schema_version="2.1",
                skill_version=skill_version if skill_version != "unknown" else SKILL_VERSION,
                knowledge_version=knowledge_version,
                coverage_strategy=coverage_strategy,
                enable_s4=enable_s4,
                initial_state="preparing",
                denominators={
                    "snapshot_total": int(plan_denoms.get("snapshot_total", len(manifest.files))),
                    "plan_scoped_total": int(plan_denoms.get("plan_scoped_total", len(manifest.files))),
                },
                emit_prepared=False,
            )

            snapshot_gaps: List[Dict[str, Any]] = list(manifest.gaps)
            for g in snapshot_gaps:
                svc._record_gap(event_store, run_id, "snapshot_gap", str(g.get("reason", "collector_gap")), source="collector", path=g.get("path", ""))
            for g in plan_out.get("scan_gaps") or []:
                svc._record_gap(event_store, run_id, "signal_scan_gap", str(g.get("reason", "read_failure")), source="signal_scan", path=g.get("path", ""))
                snapshot_gaps.append(dict(g, source="signal_scan"))

            budgets_cfg = dict(cfg.get("budgets") or {})
            b1_margin = max(2, math.ceil(0.25 * max(1, len(dispatch_units))))
            # Fan-out-aware default (`RUN-LESSONS sf-002`): calibration must
            # budget the packets the plan will actually dispatch (large units
            # split into continuations, each consuming B1), not just the
            # original unit count -- a real-target run calibrated 16 against
            # 65 packets actually dispatched.
            b1_default = max(1, est_hunt_packets + est_recon_tasks + b1_margin)
            b1_limit = int(budgets_cfg.get("bucket_1_hunt", b1_default))
            prepare_warnings: List[str] = []
            if est_hunt_packets > b1_limit:
                prepare_warnings.append(
                    f"hunt fan-out ~{est_hunt_packets} packets exceeds bucket_1_hunt limit {b1_limit}: "
                    f"mid-run budget exhaustion will pause the run and spawn continuation coverage gaps. "
                    f"Raise config packet_max_chars / context_window_tokens (packet cap now "
                    f"{packet_max_chars} chars) or plan a resume --top-up bucket_1_hunt."
                )
            if not cfg.get("context_window_tokens") and not cfg.get("packet_max_chars"):
                prepare_warnings.append(
                    f"low-capacity fallback active: neither context_window_tokens nor packet_max_chars "
                    f"was declared, so packet_max_chars defaults to {packet_max_chars} chars (~4k total tokens, "
                    "below the >=20k batch target after protocol headers). Set context_window_tokens or "
                    "packet_max_chars explicitly for large repositories."
                )
            verify_ratio = float(budgets_cfg.get("verify_ratio", 1.0))
            b2_default = max(1, math.ceil(b1_limit * verify_ratio)) if units else 0
            b2_limit = int(budgets_cfg.get("bucket_2_verify", b2_default))
            # Bucket 3 always reserves High/Critical second-opinion capacity (SD §3.4:
            # second opinion + optional S4); only the S4 share defaults to 0 and is
            # gated separately (`s4_limit`) by `--enable-s4`. RUN-LESSONS M3
            # (2026-12-13): second-opinion demand scales with CONFIRMED candidates,
            # which scale with dispatch volume, so the seed also reads the fan-out
            # estimate -- two real runs exhausted a units-only floor mid-run and
            # needed repeated manual top-ups to drain second-opinion tails.
            # (Precise calibration waits on the candidate-density baseline, D4.)
            b3_default = max(
                4,
                math.ceil(0.2 * max(1, len(dispatch_units))),
                math.ceil(0.1 * est_hunt_packets),
            )
            b3_limit = int(budgets_cfg.get("bucket_3_escalate", b3_default))
            # Prepare-time demand projection (RUN-LESSONS 4run L1/L2):
            # every one of nine real campaigns needed mid-run verify and
            # escalate top-ups because the seeds scale with units while
            # demand scales with hunt packets x candidate density. Project
            # both demands from the fan-out estimate and warn with the
            # exact top-up when the seed projects short.
            est_verify_demand = math.ceil(est_hunt_packets * CANDIDATE_RATE_PRIOR)
            est_escalate_demand = max(4, math.ceil(est_hunt_packets * ESCALATE_RATE_PRIOR))
            if units and b2_limit < est_verify_demand:
                prepare_warnings.append(
                    f"bucket_2_verify limit {b2_limit} projects short of ~{est_verify_demand} verify "
                    f"tasks (est_hunt_packets={est_hunt_packets} x candidate-rate prior "
                    f"{CANDIDATE_RATE_PRIOR}); exhaustion sets throttle_hunt and stalls Hunt dispatch "
                    f"entirely. Plan resume --top-up bucket_2_verify={est_verify_demand - b2_limit + 40}."
                )
            if b3_limit < est_escalate_demand:
                prepare_warnings.append(
                    f"bucket_3_escalate limit {b3_limit} projects short of ~{est_escalate_demand} "
                    "second-opinion tasks; a run that confirms many candidates will exhaust it "
                    f"mid-run. Plan resume --top-up bucket_3_escalate={est_escalate_demand - b3_limit + 8}."
                )
            if (
                "bucket_3_escalate" not in budgets_cfg
                and b3_limit <= max(4, math.ceil(0.2 * max(1, len(dispatch_units))))
            ):
                # An EXPLICITLY configured bucket_3 is the operator's
                # decision -- only a DEFAULT that landed on the floor is a
                # hidden risk worth a warning (sf-002 disclosure pattern).
                prepare_warnings.append(
                    f"bucket_3_escalate is at the units floor ({b3_limit}): second-opinion "
                    "demand scales with confirmed findings, which the plan cannot predict at "
                    "prepare time -- a run that confirms many candidates will exhaust it "
                    "mid-run. Plan a resume --top-up bucket_3_escalate (or set budgets."
                    "bucket_3_escalate explicitly)."
                )

            budget_ledger = BudgetLedger(conn)
            budget_ledger.init_three_buckets(
                run_id,
                bucket_1_hunt=b1_limit,
                bucket_2_verify=b2_limit,
                bucket_3_escalate=b3_limit,
                continuation_multiplier=float(cfg.get("continuation_cost_multiplier", 1.0)),
                max_continuation_per_unit=int(cfg.get("max_continuation_per_unit", 8)),
                verify_ratio=verify_ratio,
                token_soft_limit=budgets_cfg.get("token_soft_limit"),
                max_second_opinion_per_candidate=int(budgets_cfg.get("max_second_opinion_per_candidate", 1)),
                enable_s4=enable_s4,
            )

            inventory_reconciliation = reconcile_inventory(
                manifest,
                discovered_total=len(manifest.files) + len(manifest.excluded),
                units=units,
            )
            jvm_evidence_files = detect_jvm_build_evidence_files([f["path"] for f in manifest.files])
            platform_is_jvm: Optional[bool] = True if jvm_evidence_files else None
            # SDR21-023: C-interface evidence gates the C knowledge base for
            # C++ targets, exactly like JVM evidence gates Java for Kotlin/
            # Scala. Disclosed in plan metadata; consumed at packet build.
            has_c_interface = svc._snapshot_has_c_interface(Path(run_dir))

            plan_summary = {
                "schema_version": "2.1",
                "snapshot_id": snapshot_id,
                "coverage_strategy": coverage_strategy,
                "total_files": len(manifest.files),
                "total_units": len(units),
                "hunt_units": len(dispatch_units),
                "denominators": plan_denoms,
                "units": units,
                "parse_fidelity_matrix": plan_out.get("parse_fidelity_matrix", {}),
                "platform_matrix": plan_out.get("platform_matrix", {}),
                "framework_anchors": plan_out.get("framework_anchors", []),
                "knowledge_extension_packs": knowledge_catalog.active_extension_summary(),
                "source_control": manifest.source_control,
                "snapshot_gaps": snapshot_gaps,
                "drift_detected": manifest.drift_detected,
                "inventory_reconciliation": inventory_reconciliation,
                "platform_evidence": {
                    "is_jvm": platform_is_jvm,
                    "build_marker_files": jvm_evidence_files,
                    "has_c_interface": has_c_interface,
                },
                "component_detection": {
                    "roots": component_root_records,
                    "default_component_files": default_component_files,
                },
            }

            with open(run_path / "config.json", "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)

            art_mgr = ArtifactManager(run_path, conn)
            art_mgr.publish_artifact(
                run_id,
                PLAN_ARTIFACT_KIND,
                "plan/plan.json",
                json.dumps(plan_summary, indent=2).encode("utf-8"),
            )
            inventory_summary = dict(inventory_reconciliation)
            inventory_summary["snapshot_id"] = snapshot_id
            art_mgr.publish_artifact(
                run_id,
                INVENTORY_SUMMARY_ARTIFACT_KIND,
                "inventory/summary.json",
                json.dumps(inventory_summary, indent=2, sort_keys=True).encode("utf-8"),
            )
            # SDR21-028: persist the S0 global call neighborhood so the
            # S3a connector can cluster unpaired half-chains by real
            # reachability instead of boundary affinity alone.
            art_mgr.publish_artifact(
                run_id,
                INVENTORY_SUMMARY_ARTIFACT_KIND,
                "inventory/call_graph.json",
                json.dumps(
                    plan_out.get("call_graph") or {"edges": {}, "symbols_by_file": {}},
                    sort_keys=True,
                ).encode("utf-8"),
            )

            bucket_rows = {b["bucket_id"]: b for b in budget_ledger.get_summary(run_id)}
            current_rev = conn.execute("SELECT revision FROM runs WHERE run_id = ?", (run_id,)).fetchone()["revision"]
            manifest_dict = manifest.to_dict()
            manifest_dict.setdefault(
                "denominators",
                {
                    "snapshot_total": int(plan_denoms.get("snapshot_total", len(manifest.files))),
                    "plan_scoped_total": int(plan_denoms.get("plan_scoped_total", len(manifest.files))),
                },
            )
            g0_res = GateEngine().evaluate(
                run_id,
                "G0",
                {
                    "manifest": manifest_dict,
                    "plan": plan_summary,
                    "coverage_strategy": coverage_strategy,
                    "three_roots_verified": True,
                    "plan_scoped_files": int(plan_denoms.get("plan_scoped_total", len(manifest.files))),
                    "buckets": bucket_rows,
                    "revision": current_rev,
                },
            )
            event_store.append_event(
                run_id,
                "gate_evaluated",
                {
                    "gate_id": g0_res.gate_id,
                    "status": g0_res.status,
                    "revision": current_rev,
                    "reason": g0_res.reason or "G0 evaluated",
                },
            )
            if g0_res.status != "pass":
                event_store.transition_state(run_id, "prepare_failed", reason=g0_res.reason or "G0 failed")
                raise GateFailedError(f"Gate G0 failed: {g0_res.reason or 'Snapshot/Plan criteria unsatisfied'}")

            task_queue = TaskQueue(conn)
            for u in dispatch_units:
                task_queue.enqueue(
                    run_id=run_id,
                    task_key=f"hunt:{u['unit_id']}",
                    kind="hunt",
                    spec=svc._validated_task_spec({
                        "schema_version": "2.1",
                        "task_kind": "hunt",
                        "snapshot_id": snapshot_id,
                        "unit": u,
                    }),
                    priority=_hunt_dispatch_priority(u),
                )

            catalog = knowledge_catalog
            recon_primary_index, recon_base_index = catalog.get_applicable_indices(
                recon_unit.get("language", "unknown"),
                is_jvm=platform_is_jvm,
                has_c_interface=has_c_interface,
            )
            recon_task_id = task_queue.enqueue(
                run_id=run_id,
                task_key=RECON_TASK_KEY,
                kind="recon",
                spec=svc._validated_task_spec({
                    "schema_version": "2.1",
                    "task_kind": "recon",
                    "role": "hunt",
                    "snapshot_id": snapshot_id,
                    "unit": recon_unit,
                    "language_index": recon_primary_index,
                    "base_language_index": recon_base_index,
                    "knowledge_hints": {
                        "primary_language": recon_unit.get("language", "unknown"),
                        "languages_in_scope": sorted({u.get("language", "unknown") for u in units}),
                        "catalog_languages": svc._catalog_languages(),
                    },
                }),
                priority=RECON_TASK_PRIORITY,
            )

            for idx, prior_chain in enumerate(linked_prior_chains):
                cand_stub = dict(prior_chain.get("candidate") or prior_chain)
                cid = str(cand_stub.get("candidate_id") or f"prior-chain-{idx + 1}")
                cand_stub.setdefault("candidate_id", cid)
                if isinstance(cand_stub.get("source"), dict) and isinstance(cand_stub.get("sink"), dict):
                    vspec = Verifier(enforce_attempt_gate=True).build_verify_task(
                        cand_stub, snapshot_id=snapshot_id
                    )
                    vspec["prior_evidence_level"] = "E1"
                    task_queue.enqueue(
                        run_id=run_id,
                        task_key=f"verify:prior:{cid}",
                        kind="verify",
                        spec=svc._validated_task_spec(vspec),
                        priority=VERIFY_TASK_PRIORITY,
                    )

            event_store.transition_state(run_id, "ready", reason="prepare passed G0")
            prep_rev = event_store.append_event(
                run_id,
                "run_prepared",
                {
                    "snapshot_id": snapshot_id,
                    "coverage_strategy": coverage_strategy,
                    "denominators": {
                        "snapshot_total": int(plan_denoms.get("snapshot_total", len(manifest.files))),
                        "plan_scoped_total": int(plan_denoms.get("plan_scoped_total", len(manifest.files))),
                    },
                    "total_units": len(units),
                    "hunt_units": len(dispatch_units),
                    "recon_task_id": recon_task_id,
                },
            )

            total_lines = sum(int(f.get("line_count", 0) or 0) for f in manifest.files)
            plan_scoped_paths = {
                str(r.get("path"))
                for u in units
                for r in (u.get("ranges") or [])
                if isinstance(r, dict) and r.get("path")
            }
            if plan_scoped_paths:
                non_binary_lines = sum(
                    int(f.get("line_count", 0) or 0)
                    for f in manifest.files
                    if not f.get("is_binary")
                    and f.get("encoding") != "binary"
                    and str(f.get("path")) in plan_scoped_paths
                )
            else:
                non_binary_lines = sum(
                    int(f.get("line_count", 0) or 0)
                    for f in manifest.files
                    if not f.get("is_binary") and f.get("encoding") != "binary"
                )
            norm_fidelity = svc._normalize_fidelity_matrix(plan_out.get("parse_fidelity_matrix") or {})

            def _schema_bucket(row: Dict[str, Any]) -> Dict[str, Any]:
                meta = row.get("metadata") or {}
                avail = meta.get("availability") or (
                    "unavailable" if row.get("mode") == "unavailable" else "exact"
                )
                return {
                    "bucket_id": str(row["bucket_id"]),
                    "limit": int(row["limit"]),
                    "settled": int(row["settled"]),
                    "reserved": int(row["reserved"]),
                    "mode": str(row["mode"]),
                    "unit": str(row["unit"]),
                    "availability": str(avail),
                }

            three_bucket_state = {
                "bucket_1_hunt": _schema_bucket(bucket_rows[BUCKET_1_HUNT]),
                "bucket_2_verify": _schema_bucket(bucket_rows[BUCKET_2_VERIFY]),
                "bucket_3_escalate": _schema_bucket(bucket_rows[BUCKET_3_ESCALATE]),
                "calibrated_candidate_rate": None,
                "token_soft_consumed": 0,
                "token_soft_limit": budgets_cfg.get("token_soft_limit"),
            }
            g0_dict = g0_res.to_dict()
            run_state_payload: Dict[str, Any] = {
                "schema_version": "2.1",
                "run_id": run_id,
                "skill_version": skill_version if skill_version != "unknown" else SKILL_VERSION,
                "knowledge_version": knowledge_version,
                "state": "ready",
                "snapshot_id": snapshot_id,
                "mount_mode": mount_mode,
                "mount_verified": mount_verified,
                "coverage_strategy": coverage_strategy,
                "enable_s4": enable_s4,
                "salvaged_from_corrupt": False,
                "denominators": {
                    "snapshot_total": {
                        "files": int(plan_denoms.get("snapshot_total", len(manifest.files))),
                        "lines": total_lines,
                        "units": len(units),
                    },
                    "plan_scoped_total": {
                        "files": int(plan_denoms.get("plan_scoped_total", len(manifest.files))),
                        "lines": non_binary_lines,
                        "units": len(dispatch_units),
                    },
                },
                "parse_fidelity_matrix": norm_fidelity,
                "buckets": three_bucket_state,
                "capabilities": cap_map,
                "gate_results": {"G0": g0_dict},
                # F10: the prepare-time fan-out estimate and non-blocking
                # warnings are part of the immutable initialization
                # snapshot, not just the stdout envelope -- a paused run
                # resumed later (or a different CLI process reading the
                # dossier) still sees why bucket 1 was sized the way it
                # was and what the prepare pass advised.
                "est_hunt_packets": int(est_hunt_packets),
                "prepare_warnings": list(prepare_warnings),
                "report_generation_id": 0,
                "created_at": now,
                "updated_at": utc_now_iso(),
                "revision": prep_rev,
            }
            if effective_link_prior:
                run_state_payload["prior_snapshot_run"] = str(effective_link_prior)

            if svc._run_state_validator is None:
                svc._run_state_validator = SchemaValidator(load_schema("run_state", svc.schemas_dir))
            svc._run_state_validator.validate_or_raise(run_state_payload)

            art_mgr.publish_artifact(
                run_id,
                RUN_METADATA_ARTIFACT_KIND,
                "run.json",
                json.dumps(run_state_payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"),
            )
            marker_path.unlink(missing_ok=True)

            return {
                "schema_version": "2.1",
                "run_id": run_id,
                "state": "ready",
                "snapshot_id": snapshot_id,
                "mount_mode": mount_mode,
                "mount_verified": mount_verified,
                "coverage_strategy": coverage_strategy,
                "enable_s4": enable_s4,
                "recon_task_id": recon_task_id,
                "denominators": run_state_payload["denominators"],
                "buckets": three_bucket_state,
                "capabilities": cap_map,
                "warnings": prepare_warnings,
                "est_hunt_packets": est_hunt_packets,
                "est_verify_demand": est_verify_demand,
                "est_escalate_demand": est_escalate_demand,
                "plan_summary": {
                    "total_files": len(manifest.files),
                    "total_units": len(units),
                    "hunt_units": len(dispatch_units),
                    "coverage_strategy": coverage_strategy,
                },
                "source_control": manifest.source_control,
                "snapshot_gaps_count": len(snapshot_gaps),
                "inventory_reconciliation": inventory_reconciliation,
            }
        finally:
            conn.close()
