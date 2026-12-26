"""Prompt packet builder/renderer, x-untrusted-derived wrapping, and bounded continuations.

Implements SWR21-018 / SD §4.7 / DSR-024 / DSR-059:
- Fixed 7-segment header + dynamic target/derived suffix under ~4,000 token (~16,000 char) budget.
- Schema-derived unified `output_contract` (v2.1 structured trace steps `source|hop|sink`).
- Target code wrapped in `<untrusted_code>` and derived free-text wrapped in `<untrusted_derived>`
  driven automatically by `x-untrusted-derived: true` annotations in `worker_result`/`task_spec`.
- Never emits empty target packets even on 200KB single-line minified inputs: slices first
  chunk within char budget and emits bounded flat parallel continuation chunks.
- Tracks explicit `omitted_counts` and `packet_overflow` records; never silently truncates.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from auditkit.contracts.errors import InvalidInputError
from auditkit.contracts.schema_validator import collect_x_untrusted_derived_paths, load_schema
from auditkit.contracts.semantic_validator import ALLOWED_BLOCKERS, CLOSED_VERDICT_LEVEL_MATRIX


def _derive_contract_literals() -> Dict[str, Any]:
    """Derive closed enums and required keys directly from authoritative JSON Schemas (SD §1.1 SSOT)."""
    blockers_enum = tuple(ALLOWED_BLOCKERS)
    verdicts_enum = tuple(CLOSED_VERDICT_LEVEL_MATRIX.keys())
    wr_kinds: Tuple[str, ...] = ("recon", "hunt", "verify", "prove")
    cov_dims: Tuple[str, ...] = ("inventoried", "signal_scanned", "context_supplied", "observed_read", "verified_anchor")
    wr_req: Tuple[str, ...] = ("schema_version", "task_id", "attempt_id", "kind", "coverage", "records", "overflow")
    triage_dispositions: Tuple[str, ...] = ("promote_candidate", "half_chain", "not_applicable", "false_positive_anchor")
    connection_statuses: Tuple[str, ...] = ("hypothesized", "verified", "rejected", "unresolved")
    candidate_req: Tuple[str, ...] = ("candidate_id", "issue", "source", "sink", "steps", "guard_analysis", "impact_claim", "open_questions", "provenance")
    frontier_req: Tuple[str, ...] = ("frontier_id", "source", "boundary", "steps", "open_questions", "provenance")
    sink_probe_req: Tuple[str, ...] = ("probe_id", "sink", "boundary", "steps", "guard_analysis", "open_questions", "provenance")
    overflow_req: Tuple[str, ...] = ("dimension", "estimated_count", "reason")
    try:
        wr = load_schema("worker_result")
        props = wr.get("properties") or {}
        defs = wr.get("$defs") or {}
        if isinstance(wr.get("required"), list):
            wr_req = tuple(str(x) for x in wr["required"])
        if isinstance((props.get("kind") or {}).get("enum"), list):
            wr_kinds = tuple(str(x) for x in props["kind"]["enum"])
        cov_enum = (((defs.get("coverage_observation") or {}).get("properties") or {}).get("dimension") or {}).get("enum")
        if isinstance(cov_enum, list):
            cov_dims = tuple(str(x) for x in cov_enum)
        v_enum = (((defs.get("verify_decision") or {}).get("properties") or {}).get("verdict") or {}).get("enum")
        if isinstance(v_enum, list):
            verdicts_enum = tuple(str(x) for x in v_enum)
        t_enum = (((defs.get("signal_disposition") or {}).get("properties") or {}).get("disposition") or {}).get("enum")
        if isinstance(t_enum, list):
            triage_dispositions = tuple(str(x) for x in t_enum)
        c_enum = (((defs.get("connection") or {}).get("properties") or {}).get("status") or {}).get("enum")
        if isinstance(c_enum, list):
            connection_statuses = tuple(str(x) for x in c_enum)
        for def_name in (
            "candidate",
            "frontier",
            "sink_probe",
            "overflow_item",
        ):
            req = (defs.get(def_name) or {}).get("required")
            if isinstance(req, list) and req:
                req_tuple = tuple(str(x) for x in req)
                if def_name == "candidate":
                    candidate_req = req_tuple
                elif def_name == "frontier":
                    frontier_req = req_tuple
                elif def_name == "sink_probe":
                    sink_probe_req = req_tuple
                else:
                    overflow_req = req_tuple
        fd = load_schema("finding")
        b_enum = (((fd.get("properties") or {}).get("blockers") or {}).get("items") or {}).get("enum")
        if isinstance(b_enum, list):
            blockers_enum = tuple(str(x) for x in b_enum)
    except (OSError, ValueError, ImportError, KeyError, TypeError):
        pass
    return {
        "worker_result_required": wr_req,
        "worker_result_kinds": wr_kinds,
        "coverage_dimensions": cov_dims,
        "verdicts": verdicts_enum,
        "blockers": blockers_enum,
        "triage_dispositions": triage_dispositions,
        "connection_statuses": connection_statuses,
        "candidate_required": candidate_req,
        "frontier_required": frontier_req,
        "sink_probe_required": sink_probe_req,
        "overflow_required": overflow_req,
    }


_SCHEMA_DERIVED = _derive_contract_literals()
_WORKER_ENVELOPE_CONTRACT = (
    f"Required worker_result top-level JSON keys ({', '.join(_SCHEMA_DERIVED['worker_result_required'])}; "
    f"kind MUST match claimed task kind: {'|'.join(_SCHEMA_DERIVED['worker_result_kinds'])}): "
    "{schema_version: \"2.1\", task_id, attempt_id, kind, "
    f"coverage: [{{schema_version: \"2.1\", snapshot_id, unit_id, "
    f"dimension: \"({'|'.join(_SCHEMA_DERIVED['coverage_dimensions'])})\", "
    "ranges: [{path, line_start, line_end}]}], "
    "cards_cited: [\"<card_id from Primary/Base Language Index, or other:<tag>>\"], "
    f"records: [...], overflow: [{{dimension: \"<str>\", estimated_count: <int>, reason: \"<str>\"}}]}}. "
    "overflow items MUST be objects with exactly those three keys -- never plain strings. "
    "coverage ranges MUST reference files INSIDE the frozen snapshot only -- never the snapshot manifest itself, dossier files, or any path outside the snapshot tree (files absent from the manifest are rejected). "
    "snapshot_id and unit_id belong ONLY inside each coverage entry -- NEVER emit them at the top level of worker_result; no top-level keys beyond the required/card-cited/telemetry set are allowed (additionalProperties=false). "
    "cards_cited is a REQUIRED workflow step, not optional telemetry: before finalizing any record, check the Primary/Base Language Index above and cite every card id whose pitfall class informed your analysis (e.g. \\\"cpp-03\\\"), or \\\"other:<tag>\\\" when no card matches. Cards_cited is validated at submit: every id must come from the catalog (ids not in the index are rejected), so copy ids exactly as written there."
)
# (live-run lesson 2026-12-06: two consecutive runs recorded 0/150 citations
# because the old wording framed cards_cited as optional telemetry; workers
# skipped it entirely and the knowledge calibration went blind. The
# instruction-only fix (2.1.16) also failed on a third run -- the requirement
# is now enforced by the semantic validator with catalog membership.)

ROLE_OUTPUT_CONTRACTS: Dict[str, str] = {
    "recon": (
        "Emit Guard records establishing the environment baseline (plus falsification findings when recon_mode='guard_falsify'): "
        "[{schema_version: \"2.1\", guard_id, status: \"observed|not_found|unknown\", mechanism, "
        "anchors: [{snapshot_id, path, line_start, line_end, file_sha256, symbol}], "
        "applicability, exceptions: [...], global_scope: <bool>, falsified: <bool optional>}]. "
        "You may also emit hunt candidate / frontier / sink_probe records if encountered in the recon slice. "
        "Put top-level cards_cited: [...] on worker_result. "
        + _WORKER_ENVELOPE_CONTRACT
    ),
    "hunt": (
        "Emit records matching worker_result.$defs (candidate|frontier|sink_probe; distinguish by candidate_id / frontier_id / probe_id with additionalProperties=false, do NOT add extra unknown keys): "
        "[{candidate_id, issue, "
        "source: {path, line, symbol, kind, control}, "
        "sink: {path, line, symbol, kind, effect} (candidate/sink_probe ONLY -- always use key 'sink', never 'sink_probe'), "
        "steps: [{path, line, role: \"source|hop|sink\", note}], "
        "guard_analysis, impact_claim, open_questions: [...], provenance: {hunt_tasks: [\"<task_id>\"]}}] "
        f"(or frontier {{{', '.join(_SCHEMA_DERIVED['frontier_required'])}}} / "
        f"sink_probe {{{', '.join(_SCHEMA_DERIVED['sink_probe_required'])}}} -- all listed keys REQUIRED, no extra keys). "
        "source and sink MUST be objects with path and line -- never plain strings. "
        "Put top-level cards_cited: [...] on worker_result. "
        "Never pad bulk cleared tables; report skipped_ranges and unexamined_categories explicitly. "
        + _WORKER_ENVELOPE_CONTRACT
    ),
    "verify": (
        "For normal verify (kind=\"verify\"): each record IS a finding -- it must satisfy finding.schema.json "
        "EXACTLY (additionalProperties=false; that shape also satisfies the worker_result verify_decision branch). "
        "Finding records NEVER take extra keys: a top-level `reason` on a record is REJECTED (explanations belong "
        "in `issue` for confirmed/needs_validation or `counter_evidence.rationale` for rejected; the `reason` key "
        "is ONLY valid inside overflow items). "
        "Required on every record: "
        "{schema_version: \"2.1\", finding_id: \"F-<short>\", candidate_refs: [\"<candidate_id>\"], "
        "fingerprint: {algo: \"sha256\", digest: \"<64-hex -- copy ALL fingerprint fields verbatim from the packet's `Precomputed Fingerprint (trusted)` section when present (the expected digest already matches those tuple values; NEVER use a file hash or hex encoding), else sha256(issue_id|normalized_sink_path|normalized_sink_symbol|source_kind)>\", issue_id: \"<CWE/issue id -- lives HERE inside fingerprint, never at top level>\", normalized_sink_path, normalized_sink_symbol, source_kind}, "
        f"verdict: \"{'|'.join(_SCHEMA_DERIVED['verdicts'])}\", "
        "evidence_level: \"E2 for confirmed (E3 is RESERVED to S4 prove records -- a verify task MUST NOT claim E3); E1 for needs_validation/unverified; E1|E2 for rejected\", "
        "provenance: {hunt_tasks: [\"<originating hunt task_id>\"], verify_tasks: [\"<task_id>\"], verify_attempt_id: \"<attempt_id>\"} (hunt_tasks is REQUIRED by the provenance schema) "
        "+ confirmed ALSO requires non-empty: title, issue, languages: [\"<lang>\"], "
        "source: {path, line, symbol, kind}, sink: {path, line, symbol, kind}, "
        "steps: [>= 2; first role=\"source\", last role=\"sink\"; each {path, line, role: \"source|hop|sink\", note}], "
        "remediation: {change, summary, regression_test}, "
        "rating -- TWO exhaustive oneOf branches, pick by verdict (exact case; the validator cross-checks at submit): "
        "confirmed => {schema_version: \"2.1\", impact: 1..4, exploitability: 1..4, factor_reasons: {impact_why, exploitability_why}, calculated_severity: \"<matrix>\", calculated_urgency: \"<matrix>\", final_severity: \"<== calculated_severity (no undocumented adjustment)>\", final_urgency: \"<== calculated_urgency>\"} (ALL seven fields required); "
        "needs_validation => {schema_version: \"2.1\", impact: 1..4, exploitability: 1..4, validation_priority: \"<V1|V2|V3>\", calculated_severity: \"<matrix>\", final_severity: \"<== calculated_severity>\"} (the semantic validator cross-checks severity on EVERY verdict -- omitting it is rejected; NO factor_reasons and NO urgency fields in this branch). "
        "Severity matrix (impact I x exploitability X): I4: X4=Critical, X2-3=High, X1=Medium | I3: X3-4=High, X2=Medium, X1=Low | I2: X3-4=Medium, X1-2=Low | I1: X2-4=Low, X1=Info. "
        "Urgency: Critical, or High with X4 => P0; High, or Medium with X4 => P1; Medium, or Low with X>=3 => P2; else P3. Validation priority: Critical/High=V1, Medium=V2, else V3. "
        "anchors: [{snapshot_id, path, line_start, line_end, file_sha256, symbol: \"<identifier token LITERALLY PRESENT in the cited file lines -- the validator reads those lines>\"}] (confirmed needs a strong anchor), "
        "guards: [...] (optional). "
        f"needs_validation adds blockers (closed enum: {'|'.join(_SCHEMA_DERIVED['blockers'])}) + validation_plan; "
        "rejected adds counter_evidence -- anchors are MANDATORY on EVERY rejection and a rejection without at least one verifiable anchor is ALWAYS rejected by the gate. Actionable recipe: anchor the candidate's claimed sink (or source) line -- its path/line range is already in your packet spec, copy them verbatim -- and put the rebuttal in rationale (why that path does not hold: unreachable guard, capability/role check, type or layout mismatch, dead code, etc.). Shape: [{snapshot_id, path, line_start, line_end, file_sha256, symbol: \"<token LITERALLY PRESENT in the cited lines>\"}]. "
        "Worked example of a VALID rejection (copy the structure, fill real values from your packet spec): counter_evidence: {rationale: \\\"the claimed sink call site passes a compile-time constant, not attacker-controlled data -- the path dies at the argument\\\", anchors: [{snapshot_id: \\\"<snapshot id from this packet>\\\", path: \\\"<candidate sink path from spec>\\\", line_start: <sink line>, line_end: <sink line>, file_sha256: \\\"<file sha from this packet>\\\", symbol: \\\"<the exact function/token name AS WRITTEN on that cited line>\\\"}]} -- the symbol is a token literally present in the cited line text (typically the callee name), not a paraphrase; "
        "unverified adds unverified_reason. "
        "For second-opinion verify (when spec.second_opinion=true): emit a finding record for the target finding "
        "(finding_id = target id) with verdict/evidence_level E2|E1, "
        "provenance: {hunt_tasks: [...], verify_tasks: [\"<task_id>\"], verify_attempt_id: \"<attempt_id>\"}, and counter_evidence (when rejecting; non-empty rationale inside it). "
        + _WORKER_ENVELOPE_CONTRACT
    ),
    "triage": (
        f"Emit worker_result.$defs/signal_disposition records ({{signal_id, path, line, disposition: \"{'|'.join(_SCHEMA_DERIVED['triage_dispositions'])}\", rationale}}; "
        "StrongSignalTriage internal helper state: candidate_created|dismissed|pending) "
        f"plus cards_cited, skipped_ranges, unexamined_categories, and an overflow array of {{{', '.join(_SCHEMA_DERIVED['overflow_required'])}}} objects (never strings); "
        "never pad bulk cleared lists; strong signals left pending never count as reviewed. "
        + _WORKER_ENVELOPE_CONTRACT
    ),
    "connect": (
        "This is a connect_cluster task whose claimed kind is HUNT: worker_result.kind MUST be exactly \"hunt\" "
        "-- even though you evaluate hypotheses, these records are hunt-side connections, never verify verdict objects. "
        "Emit records matching worker_result.$defs/connection: [{connection_id, frontier_id, probe_id, matching_factors: [...], edge_description, "
        f"status: \"{'|'.join(_SCHEMA_DERIVED['connection_statuses'])}\"}}] "
        "(plus a separate candidate record with structured steps role source|hop|sink when status=hypothesized). "
        + _WORKER_ENVELOPE_CONTRACT
    ),
}

DEFAULT_UNTRUSTED_DERIVED_PATHS: Tuple[str, ...] = (
    "guard_analysis",
    "impact_claim",
    "open_questions",
    "steps[].note",
    "input.candidate.impact_claim",
    "input.candidate.guard_analysis",
    "input.candidate.steps[].note",
    "input.guard_analysis",
    "input.notes",
    "finding.impact_claim",
    "finding.validation_plan",
    "matching_reason",
    "hypothesis",
    "notes",
)


def _escape_untrusted_markup(text: str) -> str:
    """Prevent embedded untrusted content from breaking out of `<untrusted_*>` delimiters (case-insensitive)."""
    import re as _re
    return _re.sub(
        r"</(untrusted_(?:code|derived))",
        r"<\/\1",
        text,
        flags=_re.IGNORECASE,
    )


def _escape_xml_attr(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def wrap_untrusted_code(path: str, start_line: int, end_line: int, body: str, *, chars: str = "") -> str:
    """Wrap raw target snapshot code in `<untrusted_code>` tags."""
    chars_attr = f' chars="{_escape_xml_attr(chars)}"' if chars else ""
    safe_body = _escape_untrusted_markup(body)
    return f'<untrusted_code path="{_escape_xml_attr(path)}" lines="{start_line}-{end_line}"{chars_attr}>\n{safe_body}\n</untrusted_code>'


def wrap_untrusted_derived(field_path: str, content: Any) -> str:
    """Wrap derived model/connector notes in `<untrusted_derived>` delimiter tags (`SWR21-018`)."""
    rendered = _escape_untrusted_markup(_as_text(content))
    return f'<untrusted_derived field="{_escape_xml_attr(field_path)}">\n{rendered}\n</untrusted_derived>'


def derive_output_contract(
    role: str,
    worker_result_schema: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Derive machine-readable `output_contract` aligned with `task_spec.schema.json` `$defs/output_contract`."""
    schema = worker_result_schema
    if schema is None:
        try:
            schema = load_schema("worker_result")
        except Exception:
            schema = {}
    top_req = list(schema.get("required") or ["schema_version", "task_id", "attempt_id", "kind", "coverage", "records", "overflow"])
    step_props = (((schema.get("$defs") or {}).get("step") or {}).get("properties") or {})
    step_req = list((((schema.get("$defs") or {}).get("step") or {}).get("required") or ["path", "line", "role", "note"]))
    step_prop_names = list(step_props.keys()) if isinstance(step_props, dict) and step_props else ["path", "line", "symbol", "role", "note", "lang"]
    task_kind = "recon" if role == "recon" else ("hunt" if role in ("triage", "connect") else role)
    out: Dict[str, Any] = {
        "schema_id": str(schema.get("$id") or "worker_result.schema.json"),
        "schema_version": "2.1",
        "task_kind": task_kind,
        "required_top_level": top_req,
        "step_schema": {
            "required": step_req,
            "properties": step_prop_names,
        },
        "instructions": "step.role must be one of source|hop|sink; forbidden_roles: propagate",
    }
    if role == "verify":
        out["allowed_verdicts"] = list(CLOSED_VERDICT_LEVEL_MATRIX.keys())
        out["allowed_evidence_levels"] = ["E1", "E2"]
    return out


def _as_text(value: Any) -> str:
    """Faithful text rendering of a packet field value."""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    if value is None:
        return ""
    return str(value)


def _render_index_lines(value: Any) -> Tuple[List[str], List[str]]:
    """Render an index/guard-style packet field into text lines."""
    if value is None:
        return [], []
    if isinstance(value, str):
        if not value.strip():
            return [], []
        return [value], []
    if isinstance(value, (list, tuple)):
        return [_as_text(item) for item in value], []
    note = (
        f"expected a list of strings, got {type(value).__name__}; "
        "the supplied value is rendered verbatim below"
    )
    if isinstance(value, dict):
        return [f"{_as_text(k)}: {_as_text(v)}" for k, v in value.items()], [note]
    return [_as_text(value)], [note]


def _normalize_range_entries(ranges: Any) -> Tuple[List[Any], List[str]]:
    """Normalize a unit's ``ranges`` into iterable entries plus notes."""
    if ranges is None:
        return [], ["unit carries no ranges; no target code could be supplied"]
    if isinstance(ranges, (list, tuple)):
        return list(ranges), []
    if isinstance(ranges, dict):
        return list(ranges.values()), [
            f"ranges was a mapping with {len(ranges)} entries, not a list; "
            "its values are rendered as range entries"
        ]
    return [ranges], [
        f"ranges was {type(ranges).__name__}, not a list; "
        "the value is rendered verbatim below"
    ]


def _render_range_entry(
    entry: Any, contents: Dict[Any, Any], position: int
) -> Tuple[Optional[str], Optional[str], Optional[Dict[str, Any]]]:
    """Render one unit range entry as `(block, note, parsed_meta)`."""
    if not isinstance(entry, dict):
        return None, (
            f"range entry #{position} is {type(entry).__name__}, not an anchor "
            f"object; rendered verbatim: {_as_text(entry)}"
        ), None

    path = entry.get("path")
    start = entry.get("line_start")
    end = entry.get("line_end")

    if path is None or (isinstance(path, str) and not path.strip()):
        return None, (
            f"range entry #{position} carries no usable 'path'; "
            f"rendered verbatim: {_as_text(entry)}"
        ), None
    if start is None or end is None:
        return None, (
            f"range entry #{position} for path '{_as_text(path)}' is missing "
            f"line_start/line_end; rendered verbatim: {_as_text(entry)}"
        ), None
    try:
        start_i = max(1, int(start))
        end_i = int(end)
    except (TypeError, ValueError):
        return None, (
            f"range entry #{position} for path '{_as_text(path)}' has non-integer "
            f"line bounds (line_start={_as_text(start)}, line_end={_as_text(end)}); "
            f"rendered verbatim: {_as_text(entry)}"
        ), None

    path_text = _as_text(path)
    if path_text not in contents:
        return wrap_untrusted_code(
            path_text,
            start_i,
            end_i,
            "[unavailable] no file content was supplied for this path",
        ), None, {"path": path_text, "line_start": start_i, "line_end": end_i, "char_start": 0, "char_end": 0}

    content = _as_text(contents[path_text])
    lines = content.splitlines()
    selected_lines = lines[start_i - 1 : end_i]
    numbered_code = "\n".join(
        f"{line_num:4d} | {line}"
        for line_num, line in enumerate(selected_lines, start=start_i)
    )
    char_start = entry.get("char_start")
    char_end = entry.get("char_end")
    chars_label = ""
    if char_start is not None or char_end is not None:
        cs = max(0, int(char_start or 0))
        ce = int(char_end) if char_end is not None else len(numbered_code)
        numbered_code = numbered_code[cs:ce]
        chars_label = f"{cs}-{ce}"

    block = wrap_untrusted_code(path_text, start_i, end_i, numbered_code, chars=chars_label)
    meta = {
        "path": path_text,
        "line_start": start_i,
        "line_end": end_i,
        "char_start": int(char_start or 0),
        "char_end": int(char_end) if char_end is not None else len(numbered_code),
        "raw_numbered": numbered_code,
    }
    return block, None, meta


def split_ranges_by_manifest_width(
    ranges: List[Dict[str, Any]],
    manifest_files: Optional[List[Dict[str, Any]]] = None,
    *,
    max_chunk_chars: int = 12000,
    max_continuations: int = 32,
) -> Tuple[List[Dict[str, Any]], int]:
    """Greedily pack ranges into bounded parallel continuation chunks using manifest line widths."""
    width_by_path: Dict[str, int] = {}
    for mf in manifest_files or []:
        if not isinstance(mf, dict):
            continue
        p = str(mf.get("path") or "")
        lc = int(mf.get("line_count") or 0)
        # Key must match snapshot_manifest.schema.json ($defs/snapshot_file):
        # the collector stores byte size under "bytes" (NOT "size_bytes").
        sb = int(mf.get("bytes") or 0)
        if p and lc > 0 and sb > 0:
            width_by_path[p] = max(1, (sb + lc - 1) // lc + 8)

    batches: List[Dict[str, Any]] = []
    curr_ranges: List[Dict[str, Any]] = []
    curr_chars = 0
    omitted_ranges = 0

    for entry in ranges:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "")
        ls = max(1, int(entry.get("line_start") or 1))
        le = max(ls, int(entry.get("line_end") or ls))
        line_w = width_by_path.get(path, 88)
        est_chars = (
            int(entry["char_end"]) - int(entry.get("char_start", 0))
            if entry.get("char_end") is not None
            else (le - ls + 1) * line_w
        )
        if curr_ranges and curr_chars + est_chars > max_chunk_chars:
            if len(batches) < max_continuations:
                batches.append({"ranges": curr_ranges, "estimated_chars": curr_chars})
            else:
                omitted_ranges += len(curr_ranges)
            curr_ranges = []
            curr_chars = 0
        curr_ranges.append(dict(entry))
        curr_chars += est_chars

    if curr_ranges:
        if len(batches) < max_continuations:
            batches.append({"ranges": curr_ranges, "estimated_chars": curr_chars})
        else:
            omitted_ranges += len(curr_ranges)

    return batches, omitted_ranges


# SDR21-038 protocol-overhead input: the fixed 7-segment header is deterministic
# template text; SD §3.3 三/2 budgets it at ~4,000 tokens (~16,000 chars @ ~4 chars/token).
FIXED_PROMPT_TOKEN_ESTIMATE = 4000

# SDR21-026a per-segment soft budgets (chars ≈ tokens × 4). Overflow truncates the
# segment honestly (marker + omitted_counts), never silently.
SEGMENT_CHAR_BUDGETS = {
    "guards": 1200,             # ~300 tokens
    "language_index": 5200,     # ~1,300 tokens
    "base_language_index": 5200,
    "derived": 1400,            # ~350 tokens
}

_METHOD_MD_CACHE: Optional[str] = None
_METHOD_CORE_SUMMARY = (
    "## Core Methodology\n"
    "Paradigm: Source -> Path -> Guard -> Sink (verify guards in-context; no universal immunity).\n"
    "Evidence: E1=incomplete static (needs_validation), E2=independent static proof (confirmed, "
    "verify_attempt_id != hunt_attempt_id), E3=S4 OS-sandboxed prove only.\n"
    "Disqualify: style smells, hardcoded constants, defended paths."
)


def _load_method_markdown() -> str:
    """Load `skill/knowledge/method.md` once (empty string if unavailable)."""
    global _METHOD_MD_CACHE
    if _METHOD_MD_CACHE is None:
        mpath = Path(__file__).resolve().parents[3] / "knowledge" / "method.md"
        try:
            _METHOD_MD_CACHE = mpath.read_text(encoding="utf-8").strip() if mpath.is_file() else ""
        except OSError:
            _METHOD_MD_CACHE = ""
    return _METHOD_MD_CACHE


class PacketBuilder:
    """Builds 7-segment bounded prompt packets with `<untrusted_code>` / `<untrusted_derived>` delimiters."""

    def __init__(self, max_chars: int = 16000, *, max_continuations: int = 32) -> None:
        self.max_chars = max_chars
        self.max_continuations = max(1, int(max_continuations))
        self._untrusted_paths: Tuple[str, ...] = self._load_schema_derived_paths()

    @staticmethod
    def _load_schema_derived_paths() -> Tuple[str, ...]:
        paths = set(DEFAULT_UNTRUSTED_DERIVED_PATHS)
        for name in ("task_spec", "worker_result"):
            try:
                schema = load_schema(name)
                paths.update(collect_x_untrusted_derived_paths(schema))
            except Exception:
                continue
        return tuple(sorted(paths))

    def _render_derived_sections(self, derived_context: Optional[Dict[str, Any]]) -> Tuple[List[str], int]:
        if not derived_context or not isinstance(derived_context, dict):
            return [], 0
        budget = SEGMENT_CHAR_BUDGETS.get("derived", 1400)
        blocks: List[str] = []
        used = 0
        omitted = 0
        for k in sorted(derived_context.keys()):
            val = derived_context[k]
            if val in (None, "", [], {}):
                continue
            wrapped = wrap_untrusted_derived(k, val)
            if used + len(wrapped) > budget and blocks:
                omitted += 1
                continue
            if len(wrapped) > budget and not blocks:
                # Preserve untrusted delimiter integrity while capping body content.
                blocks.append(wrap_untrusted_derived(k, str(val)[: max(64, budget - 160)] + " [truncated: derived budget]"))
                omitted += 1
                used = budget
                continue
            blocks.append(wrapped)
            used += len(wrapped)
        return blocks, omitted

    def build_packet(
        self,
        role: str,
        snapshot_id: str,
        unit: Dict[str, Any],
        file_contents: Dict[str, str],
        guard_summary: Any = "",
        language_index: Optional[List[str]] = None,
        base_language_index: Optional[List[str]] = None,
        task_kind: Optional[str] = None,
        degrade_notes: Optional[List[str]] = None,
        derived_context: Optional[Dict[str, Any]] = None,
        manifest_files: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], str, Optional[Dict[str, Any]]]:
        """Build bounded 7-segment prompt packet with dual delimiters and parallel continuation support."""
        if role not in ROLE_OUTPUT_CONTRACTS:
            raise InvalidInputError(
                f"Unknown packet role '{role}'; expected one of {sorted(ROLE_OUTPUT_CONTRACTS)}"
            )

        if not isinstance(unit, dict):
            raise InvalidInputError(
                f"unit must be a mapping carrying unit_id/ranges, got "
                f"{type(unit).__name__}; packet cannot be bound (RUN-LESSONS O-01)"
            )
        raw_unit_id = unit.get("unit_id")
        if raw_unit_id is None or (isinstance(raw_unit_id, str) and not raw_unit_id.strip()):
            raise InvalidInputError(
                "unit carries no usable 'unit_id'; packet cannot be bound (RUN-LESSONS O-01)"
            )
        unit_id = _as_text(raw_unit_id)
        lang = _as_text(unit.get("language")).strip() or "unknown"

        notes: List[str] = list(degrade_notes or [])
        if file_contents is None:
            contents: Dict[Any, Any] = {}
            notes.append("file contents were None, expected a mapping keyed by path; affected ranges are marked unavailable below")
        elif isinstance(file_contents, dict):
            contents = file_contents
        else:
            contents = {}
            notes.append(f"file contents were {type(file_contents).__name__}, expected a mapping keyed by path; affected ranges are marked unavailable below")

        kind = task_kind or role
        omitted_counts: Dict[str, int] = {"ranges": 0, "chars": 0, "derived_items": 0}
        contract_spec = derive_output_contract(kind if kind in ("recon", "hunt", "verify", "prove") else role)

        def _bounded(label: str, body: str) -> str:
            """Per-segment budget cap (SDR21-026a): honest truncation, counted omission."""
            budget = SEGMENT_CHAR_BUDGETS.get(label)
            if budget is None or len(body) <= budget:
                return body
            dropped = len(body) - budget
            omitted_counts["chars"] = int(omitted_counts.get("chars", 0)) + dropped
            return body[:budget] + (
                f"\n[segment {label}: truncated {dropped} chars (segment budget); "
                "omission recorded in omitted_counts — no silent cut]"
            )

        # Stable cacheable prefix FIRST (role, output contract, methodology,
        # language indices, guards) so prompt-prefix caching hits across tasks;
        # volatile task identity (unit_id/snapshot/language) follows (D3-A).
        sections: List[str] = [
            f"Role: {role}",
            f"Output Contract: {ROLE_OUTPUT_CONTRACTS[role]}",
        ]
        if self.max_chars >= 24000:
            method_md = _load_method_markdown()
            sections.append(method_md if method_md else _METHOD_CORE_SUMMARY)
        else:
            sections.append(_METHOD_CORE_SUMMARY)

        if language_index:
            index_lines, index_notes = _render_index_lines(language_index)
            for note in index_notes:
                sections.append(f"[degraded] language_index: {note}")
            if index_lines:
                sections.append("## Primary Language Index\n" + _bounded("language_index", "\n".join(index_lines)))

        if base_language_index:
            base_lines, base_notes = _render_index_lines(base_language_index)
            for note in base_notes:
                sections.append(f"[degraded] base_language_index: {note}")
            if base_lines:
                sections.append("## Applicable Base Language Index\n" + _bounded("base_language_index", "\n".join(base_lines)))

        guard_lines, guard_notes = _render_index_lines(guard_summary)
        for note in guard_notes:
            sections.append(f"[degraded] guard_summary: {note}")
        if guard_lines:
            guard_text = _bounded("guards", "\n".join(guard_lines))
            if guard_text != "No environment guards established yet.":
                sections.append("## Environment Guards\n" + wrap_untrusted_derived("guard_analysis", guard_text))
            else:
                sections.append("## Environment Guards\n" + guard_text)

        # Volatile task metadata AFTER the stable prefix.
        sections.extend([
            f"# {kind.capitalize()} Task: {unit_id}",
            f"Snapshot: {snapshot_id} | Language: {lang}",
        ])
        for note in notes:
            sections.append(f"[degraded] {note}")

        if lang == "unknown":
            sections.append(
                "## Asset Note\n"
                "This unit's type is outside the language catalog. Review it "
                "as generic text content (configuration, template, documentation, or script): "
                "embedded credentials or secrets, insecure defaults, secrets leakage, "
                "template injection, and exposure or permission settings."
            )

        # Segment 6: <untrusted_derived> context section
        derived_blocks, derived_omitted = self._render_derived_sections(derived_context)
        omitted_counts["derived_items"] += derived_omitted
        if derived_blocks:
            sections.append("## Derived Context (Untrusted Hypotheses — Verify Against Code)\n" + "\n\n".join(derived_blocks))

        # Segment 7: <untrusted_code> target source code
        sections.append("## Target Code under Review")

        range_entries, range_notes = _normalize_range_entries(unit.get("ranges"))
        for note in range_notes:
            sections.append(f"[degraded] ranges: {note}")

        code_blocks: List[str] = []
        noted_entries = 0
        total_entries = len(range_entries)
        current_len = sum(len(s) for s in sections)
        leftover_entries: List[Dict[str, Any]] = []
        continuations: List[Dict[str, Any]] = []
        overflow: Optional[Dict[str, Any]] = None
        # Ranges whose real source text is rendered IN FULL in this packet -- the only
        # ranges the caller may register as `context_supplied` (no over-claiming for
        # unavailable files, partial char chunks, or overflowed tail ranges).
        supplied_ranges: List[Dict[str, Any]] = []

        for position, entry in enumerate(range_entries, start=1):
            block, note, meta = _render_range_entry(entry, contents, position)
            if note is not None:
                sections.append(f"[degraded] {note}")
                current_len += len(sections[-1])
                noted_entries += 1
                continue
            assert block is not None

            if current_len + len(block) > self.max_chars:
                if not code_blocks and meta is not None and meta.get("raw_numbered"):
                    # First range alone exceeds budget (e.g. 200KB single-line minified JS):
                    # NEVER send an empty packet! Emit chunk 1 within budget and produce flat parallel continuations.
                    raw_text = str(meta["raw_numbered"])
                    base_cs = int(meta["char_start"])
                    avail = max(256, self.max_chars - current_len - 180)
                    chunk1_text = raw_text[:avail]
                    chunk1_end = base_cs + len(chunk1_text)
                    total_raw_len = len(raw_text)
                    total_chunks = max(2, (total_raw_len + avail - 1) // avail)
                    marker = f"[partial chunk 1/{total_chunks}: chars {base_cs}..{chunk1_end} of {base_cs + total_raw_len}; tail queued via parallel continuations]"
                    code_blocks.append(
                        wrap_untrusted_code(
                            meta["path"],
                            meta["line_start"],
                            meta["line_end"],
                            f"{marker}\n{chunk1_text}",
                            chars=f"{base_cs}-{chunk1_end}",
                        )
                    )
                    # Build flat bounded continuation slices for the remainder of this range
                    offset = len(chunk1_text)
                    chunk_idx = 2
                    truncated_by_cap = False
                    while offset < total_raw_len:
                        if len(continuations) >= self.max_continuations:
                            omitted_counts["chars"] += total_raw_len - offset
                            omitted_counts["ranges"] += 1
                            truncated_by_cap = True
                            break
                        nxt = min(total_raw_len, offset + avail)
                        cont_entry = {
                            "path": meta["path"],
                            "line_start": meta["line_start"],
                            "line_end": meta["line_end"],
                            "char_start": base_cs + offset,
                            "char_end": base_cs + nxt,
                            "chunk_index": chunk_idx,
                            "total_chunks": total_chunks,
                        }
                        continuations.append(cont_entry)
                        offset = nxt
                        chunk_idx += 1

                    tail_entries = [e for e in range_entries[position:] if isinstance(e, dict)]
                    for te in tail_entries:
                        omitted_counts["ranges"] += 1
                    leftover_entries = list(continuations) + tail_entries
                    overflow = {
                        "dimension": "packet_capacity",
                        "estimated_count": max(1, len(leftover_entries)),
                        "omitted_counts": dict(omitted_counts),
                        "disposition": "uncovered_tail" if truncated_by_cap else "queued_followup",
                        "reason": f"Single range exceeded packet character budget of {self.max_chars}; split into chunk 1 + parallel continuations",
                        "leftover_ranges": leftover_entries,
                        "continuations": list(continuations),
                    }
                    break

                tail_entries = [e for e in range_entries[position - 1:] if isinstance(e, dict)]
                omitted_counts["ranges"] += max(0, total_entries - len(code_blocks) - noted_entries)
                for te in tail_entries:
                    p = str(te.get("path") or "")
                    if te.get("char_start") is not None and te.get("char_end") is not None:
                        omitted_counts["chars"] += max(0, int(te["char_end"]) - int(te["char_start"]))
                    elif p in contents:
                        file_lines = _as_text(contents[p]).splitlines()
                        ls = max(1, int(te.get("line_start") or 1))
                        le = min(len(file_lines), int(te.get("line_end") or len(file_lines)))
                        if le >= ls:
                            omitted_counts["chars"] += len("\n".join(file_lines[ls - 1 : le]))
                _, dropped_by_cap = split_ranges_by_manifest_width(
                    tail_entries,
                    manifest_files=manifest_files,
                    max_chunk_chars=max(512, int(self.max_chars * 0.85)),
                    max_continuations=self.max_continuations,
                )
                omitted_counts["ranges"] += dropped_by_cap
                leftover_entries = range_entries[position - 1:]
                # No continuation_batches key: continuation enqueue re-packs
                # ranges service-side (write-only key, removed sf-009 Q8-2);
                # dropped_by_cap solely drives the disposition verdict.
                overflow = {
                    "dimension": "packet_capacity",
                    "estimated_count": total_entries - len(code_blocks) - noted_entries,
                    "omitted_counts": dict(omitted_counts),
                    "disposition": "uncovered_tail" if dropped_by_cap > 0 else "queued_followup",
                    "reason": f"Unit ranges exceeded maximum packet character budget of {self.max_chars}",
                    "leftover_ranges": leftover_entries,
                }
                break

            code_blocks.append(block)
            current_len += len(block)
            if meta is not None and "raw_numbered" in meta:
                supplied_ranges.append(
                    {"path": meta["path"], "line_start": meta["line_start"], "line_end": meta["line_end"]}
                )

        sections.extend(code_blocks)
        full_text = "\n\n".join(sections)
        packet_digest = hashlib.sha256(full_text.encode("utf-8")).hexdigest()

        packet_dict = {
            "schema_version": "2.1",
            "snapshot_id": snapshot_id,
            "unit_id": unit_id,
            "role": role,
            "task_kind": kind,
            "output_contract": ROLE_OUTPUT_CONTRACTS[role],
            "output_contract_spec": contract_spec,
            "untrusted_derived_paths": list(self._untrusted_paths),
            "omitted_counts": omitted_counts,
            "supplied_ranges": supplied_ranges,
            "prompt_text": full_text,
            "packet_digest": packet_digest,
        }
        return packet_dict, packet_digest, overflow

    def build_hunt_packet(
        self,
        snapshot_id: str,
        unit: Dict[str, Any],
        file_contents: Dict[str, str],
        guard_summary: Any = "",
        language_index: Optional[List[str]] = None,
        base_language_index: Optional[List[str]] = None,
        derived_context: Optional[Dict[str, Any]] = None,
        manifest_files: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], str, Optional[Dict[str, Any]]]:
        """Build hunt prompt packet (role: hunt)."""
        return self.build_packet(
            "hunt",
            snapshot_id,
            unit,
            file_contents,
            guard_summary=guard_summary,
            language_index=language_index,
            base_language_index=base_language_index,
            task_kind="hunt",
            derived_context=derived_context,
            manifest_files=manifest_files,
        )

    def build_recon_packet(
        self,
        snapshot_id: str,
        unit: Dict[str, Any],
        file_contents: Dict[str, str],
        guard_summary: Any = "",
        language_indexes: Optional[Dict[str, List[str]]] = None,
        language_index: Optional[List[str]] = None,
        base_language_index: Optional[List[str]] = None,
        derived_context: Optional[Dict[str, Any]] = None,
        manifest_files: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], str, Optional[Dict[str, Any]]]:
        """Build recon prompt packet (DSR-024 / SWR21-018)."""
        recon_notes: List[str] = []
        if language_index is None and language_indexes is not None:
            if isinstance(language_indexes, dict):
                if isinstance(unit, dict):
                    language_index = language_indexes.get(_as_text(unit.get("language")) or "unknown")
            elif isinstance(language_indexes, (list, tuple)):
                language_index = list(language_indexes)
            else:
                recon_notes.append(
                    f"language_indexes was {type(language_indexes).__name__}, expected a mapping keyed by language; no primary language index could be selected"
                )

        return self.build_packet(
            "recon",
            snapshot_id,
            unit,
            file_contents,
            guard_summary=guard_summary,
            language_index=language_index,
            base_language_index=base_language_index,
            task_kind="recon",
            degrade_notes=recon_notes,
            derived_context=derived_context,
            manifest_files=manifest_files,
        )

    def render_verify(self, ctx: Dict[str, Any]) -> Dict[str, Any]:
        """SD §4.7 `PacketRenderer.render_verify(ctx)` wrapper wrapping candidate fields in `<untrusted_derived>`."""
        cand = ctx.get("candidate") or (ctx.get("input") or {}).get("candidate") or {}
        finding_in = ctx.get("finding") or (ctx.get("input") or {}).get("finding") or {}
        derived = dict(ctx.get("derived_context") or {})
        # The service-computed fingerprint is trusted ground truth and must reach
        # the worker UNCONDITIONALLY. The `<untrusted_derived>` segment has a small
        # shared char budget and renders keys in sorted order, so a verbose
        # candidate/finding block can silently drop `verify_precomputed_metadata`
        # (only an omitted_counts entry remains) — the worker was then left to
        # hand-compute sha256, and hallucinated digests (file hashes, zeros, hex
        # encodings) were rejected by the anti-forgery gate. Promote it to its own
        # trusted section outside the derived budget instead.
        fp_meta = derived.pop("verify_precomputed_metadata", None)
        if not (isinstance(fp_meta, dict) and (fp_meta.get("fingerprint") or {}).get("digest")) \
                and isinstance(finding_in, dict) and isinstance(finding_in.get("fingerprint"), dict) \
                and finding_in["fingerprint"].get("digest"):
            fp_meta = {"fingerprint": finding_in["fingerprint"]}
        trusted_fp_directive = ""
        if isinstance(fp_meta, dict) and (fp_meta.get("fingerprint") or {}).get("digest"):
            trusted_fp_directive = (
                "## Precomputed Fingerprint (trusted, service-computed — copy verbatim)\n"
                "Your finding record's fingerprint object MUST copy ALL of the following fields\n"
                "exactly as printed (algo/digest/issue_id/normalized_sink_path/normalized_sink_symbol/\n"
                "source_kind). The expected digest already matches exactly these tuple values.\n"
                "Do NOT recompute the digest, do NOT substitute a file hash, do NOT hex-encode the tuple.\n"
                f"fingerprint = {json.dumps(fp_meta['fingerprint'], ensure_ascii=False, sort_keys=True)}\n"
            )
        if isinstance(cand, dict) and cand:
            if cand.get("impact_claim"):
                derived.setdefault("input.candidate.impact_claim", cand["impact_claim"])
            if cand.get("guard_analysis"):
                derived.setdefault("input.candidate.guard_analysis", cand["guard_analysis"])
            if cand.get("steps"):
                derived.setdefault("input.candidate.steps[].note", [s.get("note", "") for s in cand["steps"] if isinstance(s, dict)])
            derived.setdefault("finding", {k: cand[k] for k in ("candidate_id", "issue", "issue_id", "source", "sink", "open_questions") if k in cand})
        trusted_so_directive = ""
        if ctx.get("second_opinion"):
            strategy = str(ctx.get("second_opinion_strategy") or "heterogeneous")
            trusted_so_directive = (
                str(ctx.get("second_opinion_contract") or "")
                or (
                    "Reverse-challenge mode: assume global protection holds or path is unreachable; "
                    "confirm ONLY with ironclad bypass evidence."
                    if strategy == "reverse_challenge"
                    else "Independently re-evaluate target finding; return corroborating or conflicting verdict."
                )
            )
            derived.setdefault(
                "second_opinion_target",
                {
                    "mode": "second_opinion",
                    "strategy": strategy,
                    "target_finding_id": finding_in.get("finding_id") if isinstance(finding_in, dict) else "",
                },
            )
        pkt, _dig, overflow = self.build_packet(
            "verify",
            snapshot_id=str(ctx.get("snapshot_id") or (cand.get("snapshot_id") if isinstance(cand, dict) else "") or "default"),
            unit=ctx.get("unit") or {"unit_id": (cand.get("candidate_id") if isinstance(cand, dict) else "") or (finding_in.get("finding_id") if isinstance(finding_in, dict) else "") or "verify-unit", "ranges": []},
            file_contents=ctx.get("file_contents") or {},
            guard_summary=ctx.get("guard_summary") or "",
            language_index=ctx.get("language_index"),
            base_language_index=ctx.get("base_language_index"),
            task_kind="verify",
            derived_context=derived,
            manifest_files=ctx.get("manifest_files"),
        )
        if trusted_fp_directive:
            # Prepend the trusted fingerprint (never budget-dropped); re-hash so
            # packet_digest keeps matching the emitted prompt_text.
            pkt["prompt_text"] = trusted_fp_directive + "\n" + (pkt.get("prompt_text") or "")
            pkt["packet_digest"] = hashlib.sha256(pkt["prompt_text"].encode("utf-8")).hexdigest()
        if ctx.get("second_opinion") and trusted_so_directive:
            strategy = str(ctx.get("second_opinion_strategy") or "heterogeneous")
            pkt["second_opinion_strategy"] = strategy
            if ctx.get("second_opinion_contract"):
                pkt["output_contract"] = str(ctx["second_opinion_contract"])
            pkt["prompt_text"] = (
                f"## Trusted Review Directive ({strategy})\n{trusted_so_directive}\n\n"
                + (pkt.get("prompt_text") or "")
            )
            pkt["packet_digest"] = hashlib.sha256(pkt["prompt_text"].encode("utf-8")).hexdigest()
        if overflow is not None:
            pkt["overflow"] = overflow
        return pkt

    def render_connect(self, ctx: Dict[str, Any]) -> Dict[str, Any]:
        """SD §4.7 `PacketRenderer.render_connect(ctx)` wrapper wrapping cluster edges in `<untrusted_derived>`."""
        derived = dict(ctx.get("derived_context") or {})
        if ctx.get("cluster_id") is not None:
            derived.setdefault("connect.cluster_id", ctx["cluster_id"])
        if ctx.get("frontiers"):
            derived.setdefault("connect.frontiers", ctx["frontiers"])
        if ctx.get("probes"):
            derived.setdefault("connect.probes", ctx["probes"])
        if ctx.get("matching_reason"):
            derived.setdefault("connect.matching_reason", ctx["matching_reason"])
        pkt, _dig, overflow = self.build_packet(
            "connect",
            snapshot_id=str(ctx.get("snapshot_id") or "default"),
            unit=ctx.get("unit") or {"unit_id": str(ctx.get("cluster_id") or "connect-cluster"), "ranges": []},
            file_contents=ctx.get("file_contents") or {},
            guard_summary=ctx.get("guard_summary") or "",
            language_index=ctx.get("language_index"),
            base_language_index=ctx.get("base_language_index"),
            task_kind="connect",
            derived_context=derived,
            manifest_files=ctx.get("manifest_files"),
        )
        if overflow is not None:
            pkt["overflow"] = overflow
        return pkt


PacketRenderer = PacketBuilder
