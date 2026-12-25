"""Typed contracts mirroring the 8 authoritative v2.1 JSON Schemas.

Every TypedDict here stays `total=False` and aligns key-for-key with its bound
schema or `$defs` entry in `skill/schemas/` (enforced by test_typed_contracts.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, TypedDict, Union

# Closed vocabulary of SelfReview anomaly categories (SWR21-023). Single
# source shared by reporting.self_review (collector) and knowledge.admission
# (portable-review admission gate) so the two can never drift.
SELF_REVIEW_ANOMALY_CATEGORIES: tuple[str, ...] = (
    "flow",
    "coverage",
    "cost",
    "verification",
    "knowledge",
    "adaptation",
    "error",
    "usage_missing",
)


@dataclass(frozen=True)
class Violation:
    """Structured schema or domain semantic validation error item."""

    path: str
    message: str
    rule_id: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "path": self.path,
            "message": self.message,
            "rule_id": self.rule_id,
        }

    @property
    def keyword(self) -> str:
        """Compatibility alias returning `rule_id`."""
        return self.rule_id

    def __str__(self) -> str:
        return f"{self.path}: {self.message} [{self.rule_id}]"


RunStateName = Literal[
    "preparing",
    "prepare_failed",
    "ready",
    "active",
    "paused",
    "finalizing",
    "complete",
    "incomplete",
    "corrupt",
    "salvaging",
    "adjudicating",
]

EvidenceLevel = Literal["E1", "E2", "E3"]
VerdictKind = Literal["confirmed", "needs_validation", "rejected", "unverified"]
FidelityKind = Literal["ast_exact", "tool_assisted", "heuristic_regex"]
CoverageStrategy = Literal["exhaustive", "tiered"]
FeatureStateKind = Literal["enforced", "mitigated", "unknown"]
GateId = Literal["G0", "G1", "G2", "G3", "G4"]
GateStatus = Literal["pass", "fail", "not_applicable"]
BucketId = Literal["bucket_1_hunt", "bucket_2_verify", "bucket_3_escalate", "adjudicate_pool"]


class LineRange(TypedDict, total=False):
    path: str
    line_start: int
    line_end: int
    char_start: int
    char_end: int
    chunk_index: int
    total_chunks: int


class Anchor(TypedDict, total=False):
    schema_version: str
    snapshot_id: str
    path: str
    line_start: int
    line_end: int
    file_sha256: str
    symbol: str


class StepItem(TypedDict, total=False):
    path: str
    line: int
    symbol: str
    role: str
    note: str
    lang: str


class CoverageObservation(TypedDict, total=False):
    schema_version: str
    snapshot_id: str
    unit_id: str
    dimension: Literal[
        "inventoried", "signal_scanned", "context_supplied", "observed_read", "verified_anchor"
    ]
    source: str
    confidence: Literal["exact", "estimated", "unknown"]
    ranges: List[LineRange]


class Candidate(TypedDict, total=False):
    schema_version: str
    candidate_id: str
    issue: str
    source: Dict[str, Any]
    sink: Dict[str, Any]
    steps: List[StepItem]
    guard_analysis: str
    impact_claim: str
    open_questions: List[str]
    provenance: Dict[str, Any]


class Frontier(TypedDict, total=False):
    schema_version: str
    frontier_id: str
    source: Dict[str, Any]
    boundary: str
    steps: List[StepItem]
    open_questions: List[str]
    provenance: Dict[str, Any]


class SinkProbe(TypedDict, total=False):
    schema_version: str
    probe_id: str
    sink: Dict[str, Any]
    boundary: str
    steps: List[StepItem]
    guard_analysis: str
    open_questions: List[str]
    provenance: Dict[str, Any]


class Connection(TypedDict, total=False):
    schema_version: str
    connection_id: str
    frontier_id: str
    probe_id: str
    matching_factors: List[str]
    edge_description: str
    status: Literal["hypothesized", "verified", "rejected", "unresolved"]


class Guard(TypedDict, total=False):
    schema_version: str
    guard_id: str
    status: Literal["observed", "not_found", "unknown"]
    mechanism: str
    anchors: List[Dict[str, Any]]
    applicability: str
    exceptions: List[str]
    global_scope: bool
    falsified: bool


class Fingerprint(TypedDict, total=False):
    algo: Literal["sha256"]
    digest: str
    issue_id: str
    normalized_sink_path: str
    normalized_sink_symbol: str
    source_kind: str


class ProveRecord(TypedDict, total=False):
    prove_id: str
    finding_id: str
    attempt_id: str
    sandbox_verified: bool
    sandbox_checks: Dict[str, bool]
    command: List[str]
    exit_code: int
    artifact_path: str
    output_sha256: str
    reproduced_at: str
    os_probe: Dict[str, Any]


class EvidenceTransition(TypedDict, total=False):
    from_level: EvidenceLevel
    to_level: EvidenceLevel
    attempt_id: str
    reason: str
    ts: str


class Claim(TypedDict, total=False):
    schema_version: str
    run_id: str
    task_id: str
    attempt_id: str
    generation: int
    claim_token: str
    expires_at: str
    packet_ref: str
    bucket: BucketId
    spec: Dict[str, Any]


class PacketUnit(TypedDict, total=False):
    unit_id: str
    ranges: List[LineRange]
    tier: Literal["T1", "T2", "T3", "T4"]
    disposition: Literal["deep_audit", "triage_batch", "inventory_only"]
    fidelity: FidelityKind
    estimated_tokens: int
    surface_class: Literal["remote", "local", "internal", "unknown"]
    batch_kind: str
    parent_unit_id: str


class OutputContract(TypedDict, total=False):
    schema_id: str
    schema_version: str
    task_kind: Literal["recon", "hunt", "verify", "prove"]
    required_top_level: List[str]
    step_schema: Dict[str, List[str]]
    allowed_verdicts: List[str]
    allowed_evidence_levels: List[str]
    instructions: str


class KnowledgeHints(TypedDict, total=False):
    primary_language: str
    languages_in_scope: List[str]
    catalog_languages: List[str]


class ReconTaskSpec(TypedDict, total=False):
    schema_version: str
    task_kind: Literal["recon"]
    role: Literal["hunt"]
    recon_mode: Literal["baseline", "guard_falsify"]
    target_guard_id: str
    snapshot_id: str
    unit: PacketUnit
    language_index: List[str]
    base_language_index: List[str]
    knowledge_hints: KnowledgeHints


class HuntTaskSpec(TypedDict, total=False):
    schema_version: str
    task_kind: Literal["hunt"]
    hunt_mode: Literal["standard", "t3_triage", "connect_cluster", "continuation"]
    snapshot_id: str
    unit: PacketUnit
    continuation_depth: int
    parent_task_id: str
    cluster_frontiers: List[Dict[str, Any]]
    cluster_probes: List[Dict[str, Any]]
    omitted_counts: Dict[str, int]
    output_contract: OutputContract
    packet_overflow: bool
    falsification: Dict[str, Any]


class VerifyTaskSpec(TypedDict, total=False):
    schema_version: str
    task_kind: Literal["verify"]
    role: Literal["verify"]
    verify_task_id: str
    candidate_id: str
    prior_evidence_level: Literal["E1"]
    snapshot_id: str
    output_contract: Union[str, OutputContract]
    requires_new_attempt: bool
    input: Dict[str, Any]
    second_opinion: bool
    second_opinion_strategy: Literal["heterogeneous", "reverse_challenge"]
    target_finding_id: str
    target_severity: str
    adjudicate: bool
    max_files: int
    max_hops: int


class ProveTaskSpec(TypedDict, total=False):
    schema_version: str
    task_kind: Literal["prove"]
    role: Literal["prove"]
    prove_task_id: str
    finding_id: str
    snapshot_id: str
    requires_new_attempt: bool
    sandbox_cfg: Dict[str, Any]
    output_contract: OutputContract
    target_finding: Dict[str, Any]


TaskSpec = Union[ReconTaskSpec, HuntTaskSpec, VerifyTaskSpec, ProveTaskSpec]


class BudgetBucketState(TypedDict, total=False):
    bucket_id: BucketId
    limit: int
    settled: int
    reserved: int
    mode: Literal["enforced", "observed", "unavailable"]
    unit: str
    availability: Literal["exact", "estimated", "unavailable"]


class CapabilityFeature(TypedDict, total=False):
    state: FeatureStateKind
    evidence: str
    reason: str


class CapabilityData(TypedDict, total=False):
    adapter: str
    adapter_version: str
    checked_at: str
    mcp_non_sandbox_disclosed: bool
    features: Dict[str, CapabilityFeature]


class GateCheckData(TypedDict, total=False):
    check_id: str
    name: str
    status: GateStatus
    message: str
    evidence_ref: str


class GateResultData(TypedDict, total=False):
    gate_id: GateId
    status: GateStatus
    checks: List[GateCheckData]
    revision: int
    reason: str
    evidence_refs: List[str]


class ErrorData(TypedDict, total=False):
    code: str
    message: str
    retryable: bool
    details: Dict[str, Any]


class RunScope(TypedDict, total=False):
    include: List[str]
    exclude: List[str]
    languages: List[str]


class SafetyAcceptance(TypedDict, total=False):
    allow_unverified_execution: bool
    allow_unverified_network: bool
    allow_unverified_write: bool
    user_approved: bool


class RunConfig(TypedDict, total=False):
    schema_version: str
    target: str
    run_dir: str
    report_language: str
    coverage_strategy: CoverageStrategy
    snapshot_from: str
    link_prior_run: str
    enable_s4: bool
    host_adapter: Literal["claude", "codex", "in_session", "session"]
    context_window_tokens: int
    packet_max_chars: int
    concurrency_probe_max: int
    framework_packs: List[str]
    scope: RunScope
    budgets: Dict[str, Any]
    safety_acceptance: SafetyAcceptance
    continuation_cost_multiplier: float
    max_continuation_per_unit: int
    packet_continuation_max_depth: int
    packet_continuation_budget_chars: int
    verify_max_files: int
    verify_max_hops: int
    second_opinion_mode: Literal["heterogeneous", "reverse_challenge"]


class SnapshotFileEntry(TypedDict, total=False):
    path: str
    sha256: str
    bytes: int
    line_count: int
    encoding: str
    component: str
    language: str
    is_binary: bool
    surface_class: Literal["remote", "local", "internal", "unknown"]
    framework_role: str


class SnapshotManifest(TypedDict, total=False):
    schema_version: str
    snapshot_id: str
    hash_algorithm: Literal["sha256"]
    root_hash: str
    files: List[SnapshotFileEntry]
    excluded: List[Dict[str, str]]
    denominators: Dict[str, int]
    collection_assumptions: List[str]
    mount_info: Dict[str, Any]
    source_control: Dict[str, Any]
    gaps: List[Dict[str, Any]]
    drift_detected: bool
    created_at: str


class Unit(TypedDict, total=False):
    schema_version: str
    unit_id: str
    snapshot_id: str
    component: str
    language: str
    language_mix: List[str]
    ranges: List[LineRange]
    risk_factors: List[str]
    tier: Literal["T1", "T2", "T3", "T4"]
    disposition: Literal["deep_audit", "triage_batch", "inventory_only"]
    fidelity: FidelityKind
    estimated_tokens: int
    surface_class: Literal["remote", "local", "internal", "unknown"]
    batch_kind: Literal[
        "standard", "sub20k_merged", "t3_batch", "symbol_chunked", "cross_boundary", "continuation"
    ]
    source_units: List[str]
    parent_unit_id: str
    overlap_lines: int
    symbol_outline: List[Dict[str, Any]]
    priority_score: float


class Usage(TypedDict, total=False):
    schema_version: str
    attempt_id: str
    dimension: str
    availability: Literal["exact", "estimated", "unavailable"]
    value: Optional[int]
    input_tokens: Optional[int]
    output_tokens: Optional[int]
    cost_usd: float
    context_window_tokens: int
    max_output_tokens: int
    cache_read_input_tokens: int
    cache_creation_input_tokens: int
    model: str
    subagent_spawned: int
    subagent_completed: int
    subagent_failed: int
    unit: str
    source: str
    reason: str


class WorkerResult(TypedDict, total=False):
    schema_version: str
    task_id: str
    attempt_id: str
    kind: Literal["recon", "hunt", "verify", "prove"]
    coverage: List[CoverageObservation]
    records: List[Dict[str, Any]]
    overflow: List[Dict[str, Any]]
    cards_cited: List[str]
    skipped_ranges: List[Dict[str, Any]]
    unexamined_categories: List[Dict[str, Any]]
    usage: Usage
    validation_log: Dict[str, Any]


class Finding(TypedDict, total=False):
    schema_version: str
    finding_id: str
    run_id: str
    candidate_refs: List[str]
    fingerprint: Fingerprint
    verdict: VerdictKind
    evidence_level: EvidenceLevel
    evidence_history: List[EvidenceTransition]
    provenance: Dict[str, Any]
    title: str
    issue: str
    languages: List[str]
    source: Dict[str, Any]
    sink: Dict[str, Any]
    steps: List[StepItem]
    anchors: List[Anchor]
    guards: List[Dict[str, Any]]
    attacker: str
    preconditions: List[str]
    rating: Dict[str, Any]
    remediation: Dict[str, Any]
    variants: List[str]
    blockers: List[str]
    validation_plan: str
    counter_evidence: Dict[str, Any]
    unverified_reason: str
    verify_task_id: str
    verify_task_state: str
    variant_search: Dict[str, Any]
    second_opinion: Dict[str, Any]
    prove_record: ProveRecord


class RunState(TypedDict, total=False):
    schema_version: str
    run_id: str
    skill_version: str
    knowledge_version: str
    state: RunStateName
    snapshot_id: str
    prior_snapshot_run: str
    mount_mode: Literal["fresh", "reflink", "hardlink", "copy"]
    mount_verified: bool
    coverage_strategy: CoverageStrategy
    est_hunt_packets: int
    prepare_warnings: List[str]
    enable_s4: bool
    salvaged_from_corrupt: bool
    incomplete_reasons: List[str]
    denominators: Dict[str, Dict[str, int]]
    parse_fidelity_matrix: Dict[str, Dict[str, Any]]
    buckets: Dict[str, Any]
    capabilities: Dict[str, CapabilityData]
    gate_results: Dict[str, GateResultData]
    last_error: ErrorData
    report_generation_id: int
    revision: int
    created_at: str
    updated_at: str


class ChainExport(TypedDict, total=False):
    schema_version: str
    export_kind: Literal["chain_export"]
    run_id: str
    snapshot_id: str
    exported_at: str
    chains: List[Dict[str, Any]]


class PortableReview(TypedDict, total=False):
    schema_version: str
    export_kind: Literal["portable_review"]
    run_id_digest: str
    skill_version: str
    knowledge_version: str
    report_generation_id: int
    revision: int
    salvaged_from_corrupt: bool
    export_locked: bool
    languages: List[Dict[str, Any]]
    metrics: Dict[str, Any]
    findings_summary: Dict[str, int]
    coverage: Dict[str, Any]
    injection_alerts: List[Dict[str, Any]]


DossierExport = Union[ChainExport, PortableReview]


def build_next_envelope(claims: List[Dict[str, Any]], status: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Compute uniform `next` response fields shared by CLI and MCP (`SD §4.1`, `§4.6`)."""
    st = status if isinstance(status, dict) else {}
    t_counts = st.get("tasks") or {}
    rem_pending = int(t_counts.get("pending", 0)) + int(t_counts.get("failed", 0))
    in_flight = int(t_counts.get("claimed", 0))
    exhausted_buckets = [
        str(b.get("dimension") or b.get("bucket_id") or "")
        for b in (st.get("budgets") or [])
        if isinstance(b, dict) and int(b.get("remaining", 0)) <= 0
    ]
    if claims:
        stop_reason = "claims_dispatched"
        guidance = (
            f"Dispatched {len(claims)} task(s); {rem_pending} pending and {in_flight} in-flight remain. "
            "Submit each attempt and continue calling `next` until queue_drained."
        )
    elif in_flight > 0:
        stop_reason = "waiting_in_flight"
        guidance = f"Waiting on {in_flight} active in-flight lease(s) ({rem_pending} pending)."
    elif rem_pending > 0 and exhausted_buckets:
        stop_reason = "budget_exhausted"
        guidance = (
            f"Queue NOT complete: {rem_pending} pending task(s) blocked by exhausted bucket(s) "
            f"{exhausted_buckets}. Run `resume --top-up <bucket>=<N>` to finish full audit."
        )
    elif rem_pending > 0:
        stop_reason = "paused_or_blocked"
        guidance = (
            f"Queue NOT complete: {rem_pending} pending task(s) remain but no claim was dispatched "
            "(check run state, backpressure throttle, or remaining bucket capacity)."
        )
    else:
        stop_reason = "queue_drained"
        guidance = "All queued tasks completed (0 pending, 0 in-flight); ready for `finalize`."
    return {
        "claims": claims,
        "remaining_pending": rem_pending,
        "in_flight": in_flight,
        "budget_exhausted_buckets": exhausted_buckets,
        "stop_reason": stop_reason,
        "guidance": guidance,
    }


