"""Hypothesis connector for linking Frontiers and Dangling Sinks.

Implements DSR-026 / DSR-058 / DR-013 / SD-04 / SR-005:
- Synthesizes connection hypotheses between outgoing frontiers and incoming sink probes.
- Matches based on symbol name, parameter signature, and boundary types.
- Never falsely promotes ambiguous or parameter-incompatible matches to verified.
- Emits Connection records with status: hypothesized, verified, rejected, unresolved.
- Unmatched frontiers/probes produce explicit ``unresolved`` records (DSR-058);
  they are never silently dropped.
- Depth, connection-count, and budget caps are enforced with explicit gap
  records (dimension + estimated_count + reason) instead of silent breaks.
- Same-name parameter-signature incompatibility prevents pairing and is
  recorded as an ``incompatible`` record.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-003  混合语言边界进入同一候选与验证流程
#   绑定实现: DSR-026, DSR-055
# SWR-005  跨单元/跨语言半链关联：未连接或超额条目有明确状态，不静默丢弃
#   绑定实现: DSR-026, DSR-058
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import json
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from auditkit.contracts.errors import InvalidInputError


def _param_arity(participant: Dict[str, Any]) -> Optional[int]:
    """Extract parameter arity from ``params`` list or ``signature`` string.

    Returns None when no signature information is declared.

    Requirements: SWR-005(参数签名,support) / DSR-026(support)
    """
    params = participant.get("params")
    if isinstance(params, list):
        return len(params)
    signature = participant.get("signature")
    if isinstance(signature, str) and signature.strip():
        inner = signature.strip()
        if inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1].strip()
        if not inner:
            return 0
        return len(inner.split(","))
    return None


_TOKEN_SPLIT = re.compile(r"[^a-z0-9_]+")


def _name_affinity(left: str, right: str) -> Optional[str]:
    """Component-aware name affinity for hypothesis joins (RUN-LESSONS O-06).

    Returns ``"exact"`` (full equality), ``"component"`` (at least one
    complete separator-delimited token shared by both names), or ``None``.
    Raw bidirectional substring containment no longer pairs anything: names
    that merely share a loose token ("util.encode" vs "encode", "encode"
    inside "encode_state") formed false hypothesis edges and spent
    independent verification budget on them. An edge now needs ONE exact
    factor (boundary or symbol) or TWO independent component factors
    (boundary AND symbol) -- a single loose component match pairs nothing.
    """
    if not left or not right:
        return None
    left_l, right_l = left.lower(), right.lower()
    if left_l == right_l:
        return "exact"
    left_tokens = {t for t in _TOKEN_SPLIT.split(left_l) if t}
    right_tokens = {t for t in _TOKEN_SPLIT.split(right_l) if t}
    if left_tokens & right_tokens:
        return "component"
    return None


class HypothesisConnector:
    """Connects Frontiers and SinkProbes into candidate paths.

    Requirements: SWR-003(跨语言边界), SWR-005(半链关联) / DSR-026(不伪verified)
    """

    def connect(
        self,
        frontiers: List[Dict[str, Any]],
        probes: List[Dict[str, Any]],
        max_connections: int = 50,
        max_depth: int = 1,
        budget: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Attempt to join frontiers and probes (backward-compatible form).

        Returns: (connections, synthesized_candidates)

        Requirements: SWR-005(连接假设,support) / DSR-026(support)
        """
        result = self.connect_ex(
            frontiers,
            probes,
            max_connections=max_connections,
            max_depth=max_depth,
            budget=budget,
        )
        return result["connections"], result["candidates"]

    def connect_ex(
        self,
        frontiers: List[Dict[str, Any]],
        probes: List[Dict[str, Any]],
        max_connections: int = 50,
        max_depth: int = 1,
        budget: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Attempt to join frontiers and probes with explicit dispositions.

        - ``max_depth`` caps the hypothesis chain depth. This connector only
          performs direct (depth-1) joins; deeper multi-hop chains are not
          attempted and the involved records stay in ``unresolved`` with a
          reason.
        - ``budget`` optionally caps the number of pairing evaluations (work
          units). Actual charge accounting stays in the LED domain; this only
          respects the allowance it is given.
        - When ``max_connections`` or ``budget`` is exhausted, remaining
          unscheduled items produce a gap record
          (dimension + estimated_count + reason), mirroring hunter overflow.

        Returns a dict with keys: connections, candidates, unresolved,
        incompatible, gaps, stats.

        Requirements: SWR-003(跨语言保留未决), SWR-005(未连接显式状态) / DSR-026(不兼容不成verified), DSR-058(无匹配与超额留缺口)
        """
        if max_connections < 1:
            raise InvalidInputError(f"max_connections must be >= 1, got {max_connections}")
        if max_depth < 1:
            raise InvalidInputError(f"max_depth must be >= 1, got {max_depth}")
        if budget is not None and budget < 0:
            raise InvalidInputError(f"budget must be >= 0 or None, got {budget}")

        connections: List[Dict[str, Any]] = []
        candidates: List[Dict[str, Any]] = []
        unresolved: List[Dict[str, Any]] = []
        incompatible: List[Dict[str, Any]] = []
        gaps: List[Dict[str, Any]] = []

        matched_frontier_ids: set = set()
        matched_probe_ids: set = set()
        evaluations = 0
        stopped_by_cap: Optional[str] = None
        unscheduled_frontiers: List[Dict[str, Any]] = []

        if max_depth > 1:
            gaps.append({
                "dimension": "connection_depth",
                "estimated_count": max(len(frontiers), len(probes)),
                "reason": (
                    f"Direct depth-1 joins only; deeper hypothesis chains beyond "
                    f"max_depth={max_depth} were not attempted."
                ),
            })

        for f_index, f in enumerate(frontiers):
            if len(connections) >= max_connections:
                stopped_by_cap = "connections"
                unscheduled_frontiers = frontiers[f_index:]
                break
            if budget is not None and evaluations >= budget:
                stopped_by_cap = "budget"
                unscheduled_frontiers = frontiers[f_index:]
                break

            f_boundary = str(f.get("boundary") or "").lower()
            f_source = f.get("source") if isinstance(f.get("source"), dict) else {}
            f_id = f.get("frontier_id", "")
            frontier_matched = False

            for p in probes:
                if len(connections) >= max_connections:
                    stopped_by_cap = "connections"
                    unscheduled_frontiers = frontiers[f_index + 1:]
                    break
                if budget is not None and evaluations >= budget:
                    stopped_by_cap = "budget"
                    unscheduled_frontiers = frontiers[f_index + 1:]
                    break

                evaluations += 1
                p_boundary = str(p.get("boundary") or "").lower()
                p_sink = p.get("sink") if isinstance(p.get("sink"), dict) else {}
                p_id = p.get("probe_id", "")

                # Name affinity FIRST (RUN-LESSONS O-06): only check parameter
                # arity compatibility between pairs that actually share boundary
                # or symbol affinity, so unrelated functions are not flagged incompatible.
                f_sym = str(f_source.get("symbol") or "").lower()
                p_sym = str(p_sink.get("symbol") or "").lower()
                b_affinity = _name_affinity(f_boundary, p_boundary)
                s_affinity = _name_affinity(f_sym, p_sym)
                edge_warranted = (
                    b_affinity == "exact"
                    or s_affinity == "exact"
                    or (b_affinity == "component" and s_affinity == "component")
                )
                if not edge_warranted:
                    continue

                # Same-name parameter-signature compatibility: a declared
                # arity mismatch prevents pairing entirely (DSR-026).
                f_arity = _param_arity(f_source)
                p_arity = _param_arity(p_sink)
                if f_arity is not None and p_arity is not None and f_arity != p_arity:
                    incompatible.append({
                        "schema_version": "2.1",
                        "frontier_id": f_id,
                        "probe_id": p_id,
                        "frontier_symbol": f_source.get("symbol", ""),
                        "probe_symbol": p_sink.get("symbol", ""),
                        "frontier_arity": f_arity,
                        "probe_arity": p_arity,
                        "reason": (
                            f"Parameter signature mismatch: frontier arity {f_arity} "
                            f"vs probe arity {p_arity}; pair not formed"
                        ),
                    })
                    continue

                matching_factors: List[str] = []
                if b_affinity:
                    label = "Boundary match" if b_affinity == "exact" else "Boundary component match"
                    matching_factors.append(f"{label}: '{f_boundary}' ~ '{p_boundary}'")
                if s_affinity:
                    label = "Symbol affinity" if s_affinity == "exact" else "Symbol component affinity"
                    matching_factors.append(f"{label}: '{f_sym}' ~ '{p_sym}'")

                if matching_factors:
                    frontier_matched = True
                    matched_probe_ids.add(p_id)
                    conn_id = f"conn-{uuid.uuid4().hex[:8]}"
                    # Connections default to hypothesized; heuristic joins are
                    # never promoted to verified (DSR-058).
                    status = "hypothesized"

                    conn = {
                        "schema_version": "2.1",
                        "connection_id": conn_id,
                        "frontier_id": f_id,
                        "probe_id": p_id,
                        "matching_factors": matching_factors,
                        "status": status,
                    }
                    connections.append(conn)

                    # Synthesize linked candidate for independent verification
                    cand_id = f"cand-linked-{uuid.uuid4().hex[:8]}"
                    combined_steps = list(f.get("steps", [])) + list(p.get("steps", []))

                    synth_candidate = {
                        "schema_version": "2.1",
                        "candidate_id": cand_id,
                        "issue": f"cross_boundary:{f_boundary}",
                        "source": f_source,
                        "sink": p_sink,
                        "steps": combined_steps,
                        "guard_analysis": p.get("guard_analysis", "Cross-boundary guard unverified"),
                        "impact_claim": "Hypothesized cross-module/cross-language taint flow",
                        "open_questions": [
                            f"Verify actual parameter compatibility across {f_boundary}",
                            f"Confirm {f_id} routes to {p_id}",
                        ],
                        "provenance": {
                            "candidates": [f_id, p_id],
                            "hunt_tasks": list(set(
                                ((f.get("provenance") or {}).get("hunt_tasks", []) if isinstance(f.get("provenance"), dict) else [])
                                + (((p.get("provenance") or {}).get("hunt_tasks", [])) if isinstance(p.get("provenance"), dict) else [])
                            )),
                        },
                    }
                    candidates.append(synth_candidate)

            if frontier_matched:
                matched_frontier_ids.add(f_id)
            elif stopped_by_cap is None:
                unresolved.append({
                    "schema_version": "2.1",
                    "kind": "frontier",
                    "frontier_id": f_id,
                    "record": f,
                    "reason": "No compatible sink probe matched this frontier.",
                })

        # Probes that were evaluated but never matched become unresolved; they
        # are never silently dropped (DSR-058). Probes skipped because a cap
        # hit first are accounted in the gap record below instead.
        evaluated_probe_ids = set()
        if stopped_by_cap is None:
            for p in probes:
                p_id = p.get("probe_id", "")
                evaluated_probe_ids.add(p_id)
                if p_id not in matched_probe_ids:
                    unresolved.append({
                        "schema_version": "2.1",
                        "kind": "probe",
                        "probe_id": p_id,
                        "record": p,
                        "reason": "No compatible frontier matched this sink probe.",
                    })

        if stopped_by_cap == "connections":
            gaps.append({
                "dimension": "connections",
                "estimated_count": len(unscheduled_frontiers),
                "reason": (
                    f"Connection cap {max_connections} reached; remaining frontiers "
                    f"(and their probes) were not scheduled."
                ),
            })
        elif stopped_by_cap == "budget":
            gaps.append({
                "dimension": "connection_budget",
                "estimated_count": len(unscheduled_frontiers),
                "frontiers_total": len(frontiers),
                "probes_total": len(probes),
                "evaluations_used": evaluations,
                "reason": (
                    f"Pairing budget {budget} exhausted after {evaluations} evaluations "
                    f"(frontiers={len(frontiers)}, probes={len(probes)}); remaining frontiers "
                    f"(and their probes) were not scheduled. Budget charge "
                    f"accounting remains in the LED domain."
                ),
            })

        stats = {
            "frontiers": len(frontiers),
            "probes": len(probes),
            "connections": len(connections),
            "candidates": len(candidates),
            "unresolved": len(unresolved),
            "incompatible": len(incompatible),
            "gaps": len(gaps),
            "evaluations": evaluations,
            "budget": budget,
        }

        return {
            "schema_version": "2.1",
            "connections": connections,
            "candidates": candidates,
            "unresolved": unresolved,
            "incompatible": incompatible,
            "gaps": gaps,
            "stats": stats,
        }

    def stitch(
        self,
        frontiers: List[Dict[str, Any]],
        probes: List[Dict[str, Any]],
        graph: Optional[Any] = None,
        *,
        min_batch_tokens: int = 20000,
        chars_per_token: int = 4,
        max_connections: int = 50,
        budget: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Batch-connect Frontiers and SinkProbes using S0 `CallGraph` (`SWR21-019`, `SD §4.7`).

        Abandons sub-20k micro-connection tasks:
        - Clusters unpaired frontiers/probes via `CallGraph` reachability and boundary affinity
          until each cluster reaches `>= min_batch_tokens` (default 20,000 tokens).
        - Leftover isolated items (< min_batch_tokens) are NEVER emitted as standalone tasks;
          they are packaged into `attachments` keyed by target `probe_id` / `sink_path` to fold
          into target Sink Verify packets as neighborhood context.
        """
        base = self.connect_ex(
            frontiers,
            probes,
            max_connections=max_connections,
            max_depth=1,
            budget=budget,
        )

        # Gather unpaired items plus any graph-connected context estimates
        unpaired_items: List[Dict[str, Any]] = list(base.get("unresolved") or [])

        def _graph_neighbors(node_key: str) -> List[str]:
            if graph is None or not node_key:
                return []
            if hasattr(graph, "neighbors") and callable(graph.neighbors):
                return [str(n) for n in (graph.neighbors(node_key) or [])]
            if isinstance(graph, dict):
                raw = graph.get(node_key)
                if isinstance(raw, (list, set, tuple)):
                    return [str(n) for n in raw]
            edges = getattr(graph, "edges", None)
            if isinstance(edges, dict):
                return [str(n) for n in (edges.get(node_key) or [])]
            return []

        def _estimate_tokens(item: Dict[str, Any]) -> int:
            rec = item.get("record") if isinstance(item.get("record"), dict) else item
            explicit = rec.get("estimated_tokens") or item.get("estimated_tokens")
            if isinstance(explicit, int) and explicit > 0:
                return explicit
            body_chars = len(json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str))
            return max(250, (body_chars + max(1, chars_per_token) - 1) // max(1, chars_per_token))

        # Group by connected affinity key (CallGraph root or boundary/path group)
        buckets: Dict[str, List[Dict[str, Any]]] = {}
        for item in unpaired_items:
            rec = item.get("record") if isinstance(item.get("record"), dict) else item
            ep = rec.get("source") or rec.get("sink") or {}
            sym = str(ep.get("symbol") or ep.get("path") or "")
            nbrs = _graph_neighbors(sym)
            group_key = (
                f"cg:{min([sym] + nbrs)}" if nbrs else f"b:{rec.get('boundary') or 'default'}"
            )
            buckets.setdefault(group_key, []).append(item)

        clusters: List[Dict[str, Any]] = []
        attachments: List[Dict[str, Any]] = []

        # Greedily merge groups into >= min_batch_tokens clusters; sub-20k tail becomes Verify attachments
        acc_items: List[Dict[str, Any]] = []
        acc_tokens = 0
        acc_frontiers: List[Dict[str, Any]] = []
        acc_probes: List[Dict[str, Any]] = []

        def _flush_cluster() -> None:
            nonlocal acc_items, acc_tokens, acc_frontiers, acc_probes
            clusters.append({
                "schema_version": "2.1",
                "cluster_id": f"conn-cluster-{len(clusters) + 1:03d}",
                "task_kind": "connect",
                "estimated_tokens": acc_tokens,
                "frontiers": list(acc_frontiers),
                "probes": list(acc_probes),
                "items": list(acc_items),
            })
            acc_items = []
            acc_tokens = 0
            acc_frontiers = []
            acc_probes = []

        for gkey in sorted(buckets.keys()):
            for item in buckets[gkey]:
                toks = _estimate_tokens(item)
                acc_items.append(item)
                acc_tokens += toks
                rec = item.get("record") if isinstance(item.get("record"), dict) else item
                if item.get("kind") == "frontier" or rec.get("frontier_id"):
                    acc_frontiers.append(rec)
                else:
                    acc_probes.append(rec)
                if acc_tokens >= min_batch_tokens:
                    _flush_cluster()

        # Leftover tail (< min_batch_tokens): fold into Sink Verify neighborhood attachments cleanly
        if acc_items:
            target_probe_ids = [str(p.get("probe_id") or "") for p in probes if p.get("probe_id")]
            for item in acc_items:
                rec = item.get("record") if isinstance(item.get("record"), dict) else item
                sink_ref = (rec.get("sink") or {}).get("path") or rec.get("probe_id") or (target_probe_ids[0] if target_probe_ids else "verify-neighborhood")
                attachments.append({
                    "schema_version": "2.1",
                    "target_ref": str(sink_ref),
                    "attachment_kind": "neighborhood_context",
                    "item_kind": item.get("kind") or "unknown",
                    "estimated_tokens": _estimate_tokens(item),
                    "record": rec,
                })

        stats = dict(base.get("stats") or {})
        stats.update({
            "min_batch_tokens": min_batch_tokens,
            "cluster_count": len(clusters),
            "attachment_count": len(attachments),
            "sub_20k_tasks_emitted": 0,
        })
        return {
            "schema_version": "2.1",
            "clusters": clusters,
            "attachments": attachments,
            "connections": base["connections"],
            "candidates": base["candidates"],
            "unresolved": base["unresolved"],
            "incompatible": base["incompatible"],
            "gaps": base["gaps"],
            "stats": stats,
        }


Connector = HypothesisConnector
