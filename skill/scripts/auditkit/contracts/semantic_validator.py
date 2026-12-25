"""Semantic validation engine for polyglot-audit v2.1.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.2, §4.7 and SWR21-004:
- `semantic_check(kind, instance, ctx)` returns structured `list[Violation]`.
- Enforces closed verdict x evidence_level matrix:
  confirmed -> {E2, E3}, needs_validation -> {E1}, rejected -> {E1, E2}, unverified -> {E1}.
- Enforces monotonic evidence transitions (E1 -> E2 -> E3; reason-missing downgrade
  falls back strictly to E1 via `downgrade_to_e1`; direct E3 -> E2 bypass rejected).
- Enforces independent verification attempt (`verify_attempt_id != hunt_attempt_id`).
- Enforces strong anchor verification (manifest bounds, SHA-256, and claimed symbol token
  actually present in the specified snapshot lines).
- Enforces `E3` sole producer invariant (`prove/<id>.json` / `prove_record` with 4 OS sandbox checks).
- Enforces deterministic 4-tuple fingerprint `sha256(issue_id|sink_path|sink_symbol|source_kind)`.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from auditkit.contracts.errors import ValidationRejected
from auditkit.contracts.types import Violation

SEVERITY_ORDER: List[str] = ["Info", "Low", "Medium", "High", "Critical"]
URGENCY_ORDER: List[str] = ["P3", "P2", "P1", "P0"]

CLOSED_VERDICT_LEVEL_MATRIX: Dict[str, Tuple[str, ...]] = {
    "confirmed": ("E2", "E3"),
    "needs_validation": ("E1",),
    "rejected": ("E1", "E2"),
    "unverified": ("E1",),
}

ALLOWED_EVIDENCE_TRANSITIONS: Tuple[Tuple[str, str], ...] = (
    ("E1", "E2"),
    ("E2", "E3"),
    ("E2", "E1"),
    ("E3", "E1"),
)

ALLOWED_BLOCKERS: Tuple[str, ...] = (
    "missing_runtime_config",
    "missing_external_dependency",
    "ambiguous_call_target",
    "soft_cap_truncated",
    "unproven_guard_falsification",
    "insufficient_evidence",
    "environmental_blocker",
)


def calculate_severity(impact: int, exploitability: int) -> str:
    """Compute severity grade from the 4x4 Impact x Exploitability matrix."""
    if impact == 4:
        if exploitability == 4:
            return "Critical"
        if exploitability in (2, 3):
            return "High"
        return "Medium"
    if impact == 3:
        if exploitability in (3, 4):
            return "High"
        if exploitability == 2:
            return "Medium"
        return "Low"
    if impact == 2:
        if exploitability in (3, 4):
            return "Medium"
        return "Low"
    if impact == 1:
        if exploitability in (2, 3, 4):
            return "Low"
        return "Info"
    raise ValueError(f"Invalid impact {impact} or exploitability {exploitability}")


def calculate_urgency(severity: str, exploitability: int) -> str:
    """Compute urgency tier P0-P3 from final severity and exploitability."""
    if severity == "Critical" or (severity == "High" and exploitability == 4):
        return "P0"
    if severity == "High" or (severity == "Medium" and exploitability == 4):
        return "P1"
    if severity == "Medium" or (severity == "Low" and exploitability >= 3):
        return "P2"
    return "P3"


def calculate_validation_priority(impact: int, exploitability: int) -> str:
    """Compute validation priority V1-V3 for `needs_validation` findings."""
    sev = calculate_severity(impact, exploitability)
    if sev in ("Critical", "High"):
        return "V1"
    if sev == "Medium":
        return "V2"
    return "V3"


def normalize_fingerprint_path(path: str) -> str:
    """Normalize a snapshot relative path into POSIX forward-slash form for deterministic deduplication."""
    norm = os.path.normpath(path.replace("\\", "/")).replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.strip("/")


def normalize_fingerprint_symbol(symbol: str) -> str:
    """Normalize symbol whitespace so minor formatting differences do not split duplicates."""
    return " ".join((symbol or "").strip().split())


def compute_finding_fingerprint(
    issue_id: str,
    sink_path: str,
    sink_symbol: str,
    source_kind: str,
) -> str:
    """Compute SHA-256 of the deterministic 4-tuple `issue_id|sink_path|sink_symbol|source_kind`."""
    norm_path = normalize_fingerprint_path(sink_path)
    norm_sym = normalize_fingerprint_symbol(sink_symbol)
    raw = f"{issue_id.strip()}|{norm_path}|{norm_sym}|{source_kind.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def count_lines_closed_interval(text: str) -> int:
    """Count lines using v2.1 1-based closed interval rules (empty=0, CRLF=1, trailing newline adds none)."""
    if not text:
        return 0
    return len(text.replace("\r\n", "\n").splitlines())


def verify_symbol_in_lines(text: str, start_line: int, end_line: int, symbol: str) -> bool:
    """Return True if `symbol` appears as a code token in 1-based closed line interval `[start_line, end_line]`."""
    lines = text.replace("\r\n", "\n").splitlines()
    if start_line < 1 or end_line < start_line or end_line > len(lines):
        return False
    slice_text = "\n".join(lines[start_line - 1 : end_line])
    sym = (symbol or "").strip()
    if not sym:
        return False
    # Exact token boundary check when symbol is identifier-like; substring fallback for qualified tokens like a.b()
    if re.fullmatch(r"[A-Za-z_]\w*", sym):
        return re.search(rf"(?<![\w$]){re.escape(sym)}(?![\w$])", slice_text) is not None
    return sym in slice_text


def downgrade_to_e1(
    finding: Dict[str, Any],
    reason: str,
    *,
    attempt_id: str = "system-downgrade",
    preserve_prove_record: bool = False,
) -> Dict[str, Any]:
    """Single monotonic downgrade sink returning an `E2`/`E3` finding solely to `E1`."""
    out = copy.deepcopy(finding)
    prev_level = str(out.get("evidence_level") or "E1")
    out["evidence_level"] = "E1"
    if prev_level != "E1":
        history = list(out.get("evidence_history") or [])
        history.append(
            {
                "from_level": prev_level,
                "to_level": "E1",
                "attempt_id": attempt_id,
                "reason": reason or "Missing factor rationale; downgraded to E1",
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
        )
        out["evidence_history"] = history
    if not preserve_prove_record:
        out.pop("prove_record", None)
    if out.get("verdict") == "confirmed":
        out["verdict"] = "needs_validation"
        blockers = list(out.get("blockers") or [])
        if "insufficient_evidence" not in blockers:
            blockers.append("insufficient_evidence")
        out["blockers"] = blockers
        if not out.get("validation_plan"):
            out["validation_plan"] = f"Re-verify downgraded claim: {reason}"
        if isinstance(out.get("rating"), dict):
            rating = dict(out["rating"])
            rating.pop("calculated_urgency", None)
            rating.pop("final_urgency", None)
            rating.pop("factor_reasons", None)
            rating.pop("adjustment", None)
            if isinstance(rating.get("impact"), int) and isinstance(rating.get("exploitability"), int):
                rating["validation_priority"] = calculate_validation_priority(
                    rating["impact"], rating["exploitability"]
                )
            out["rating"] = rating
    return out


def _read_snapshot_text(
    rel_path: str,
    *,
    snapshot_root: Optional[Path] = None,
    file_reader: Optional[Callable[[str], Optional[str]]] = None,
) -> Optional[str]:
    if file_reader is not None:
        return file_reader(rel_path)
    if snapshot_root is not None:
        candidate = (snapshot_root / rel_path).resolve()
        root_resolved = snapshot_root.resolve()
        if str(candidate).startswith(str(root_resolved) + os.sep) and candidate.is_file():
            try:
                return candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
    return None


def _check_run_references(obj: Any, current_run_id: str, path: str, violations: List[Violation]) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key == "run_id":
                if val != current_run_id:
                    violations.append(
                        Violation(
                            path=f"{path}.run_id",
                            message=f"cross-run reference '{val}' does not match current run '{current_run_id}'",
                            rule_id="cross_run_ref",
                        )
                    )
            else:
                _check_run_references(val, current_run_id, f"{path}.{key}", violations)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_run_references(item, current_run_id, f"{path}[{idx}]", violations)


def _check_anchor(
    anchor: Any,
    path_prefix: str,
    manifest_files: Dict[str, Dict[str, Any]],
    *,
    require_symbol: bool,
    snapshot_root: Optional[Path],
    file_reader: Optional[Callable[[str], Optional[str]]],
    violations: List[Violation],
) -> None:
    if not isinstance(anchor, dict):
        violations.append(Violation(path=path_prefix, message="anchor must be an object", rule_id="anchor_type"))
        return

    file_path = anchor.get("path", "")
    line_start = anchor.get("line_start")
    line_end = anchor.get("line_end")
    file_sha256 = anchor.get("file_sha256", "")
    symbol = anchor.get("symbol", "")

    if not isinstance(file_path, str) or not file_path:
        violations.append(Violation(path=f"{path_prefix}.path", message="anchor.path must be non-empty", rule_id="anchor_path"))
        return
    if not isinstance(line_start, int) or isinstance(line_start, bool) or line_start < 1:
        violations.append(Violation(path=f"{path_prefix}.line_start", message="line_start must be integer >= 1", rule_id="anchor_line"))
        return
    if not isinstance(line_end, int) or isinstance(line_end, bool) or line_end < line_start:
        violations.append(
            Violation(path=f"{path_prefix}.line_end", message=f"line_end ({line_end}) < line_start ({line_start})", rule_id="anchor_line")
        )
        return

    if manifest_files:
        if file_path not in manifest_files:
            violations.append(
                Violation(path=f"{path_prefix}.path", message=f"file '{file_path}' not found in snapshot manifest", rule_id="anchor_missing_file")
            )
            return
        mf = manifest_files[file_path]
        if file_sha256 and mf.get("sha256") != file_sha256:
            violations.append(
                Violation(
                    path=f"{path_prefix}.file_sha256",
                    message=f"sha256 mismatch for '{file_path}'",
                    rule_id="anchor_sha256",
                )
            )
        line_count = mf.get("line_count")
        if isinstance(line_count, int) and not isinstance(line_count, bool) and line_count >= 0 and line_end > line_count:
            violations.append(
                Violation(
                    path=f"{path_prefix}.line_end",
                    message=f"line_end ({line_end}) exceeds file line_count ({line_count}) for '{file_path}'",
                    rule_id="anchor_bounds",
                )
            )

    if require_symbol:
        if not isinstance(symbol, str) or not symbol.strip():
            violations.append(
                Violation(
                    path=f"{path_prefix}.symbol",
                    message="strong anchor requires a non-empty claimed symbol",
                    rule_id="anchor_symbol_missing",
                )
            )
            return
        text = _read_snapshot_text(file_path, snapshot_root=snapshot_root, file_reader=file_reader)
        if text is not None:
            actual_lines = count_lines_closed_interval(text)
            if line_end > actual_lines:
                violations.append(
                    Violation(
                        path=f"{path_prefix}.line_end",
                        message=f"line_end ({line_end}) exceeds file line count ({actual_lines}) for '{file_path}'",
                        rule_id="anchor_bounds",
                    )
                )
            elif not verify_symbol_in_lines(text, line_start, line_end, symbol):
                violations.append(
                    Violation(
                        path=f"{path_prefix}.symbol",
                        message=f"claimed symbol '{symbol}' not found in '{file_path}:{line_start}-{line_end}'",
                        rule_id="anchor_symbol_not_found",
                    )
                )


def _check_rating(rating: Any, is_confirmed: bool, violations: List[Violation], path_prefix: str = "rating") -> None:
    if not isinstance(rating, dict):
        violations.append(Violation(path=path_prefix, message="rating must be an object", rule_id="rating_type"))
        return

    impact = rating.get("impact")
    exploitability = rating.get("exploitability")
    if not isinstance(impact, int) or isinstance(impact, bool) or not (1 <= impact <= 4):
        violations.append(Violation(path=f"{path_prefix}.impact", message="impact must be integer 1..4", rule_id="rating_bounds"))
        return
    if not isinstance(exploitability, int) or isinstance(exploitability, bool) or not (1 <= exploitability <= 4):
        violations.append(
            Violation(path=f"{path_prefix}.exploitability", message="exploitability must be integer 1..4", rule_id="rating_bounds")
        )
        return

    if is_confirmed:
        reasons = rating.get("factor_reasons")
        if not isinstance(reasons, dict) or not reasons.get("impact_why") or not reasons.get("exploitability_why"):
            violations.append(
                Violation(
                    path=f"{path_prefix}.factor_reasons",
                    message="rating requires non-empty impact_why and exploitability_why",
                    rule_id="rating_reasons",
                )
            )

    expected_sev = calculate_severity(impact, exploitability)
    calc_sev = rating.get("calculated_severity")
    if is_confirmed or "calculated_severity" in rating:
        if calc_sev != expected_sev:
            violations.append(
                Violation(
                    path=f"{path_prefix}.calculated_severity",
                    message=f"expected '{expected_sev}', got '{calc_sev}'",
                    rule_id="rating_matrix",
                )
            )

    expected_urg = calculate_urgency(expected_sev, exploitability)
    final_sev = rating.get("final_severity")
    final_urg = rating.get("final_urgency")
    adjustment = rating.get("adjustment")

    if not is_confirmed:
        if "calculated_urgency" in rating or "final_urgency" in rating:
            violations.append(
                Violation(
                    path=path_prefix,
                    message="needs_validation rating must not carry repair urgency; use validation_priority",
                    rule_id="rating_pending_urgency_forbidden",
                )
            )
        if "factor_reasons" in rating:
            violations.append(
                Violation(
                    path=f"{path_prefix}.factor_reasons",
                    message="needs_validation rating must not carry unverified factor_reasons",
                    rule_id="rating_pending_reasons_forbidden",
                )
            )
        if "adjustment" in rating:
            violations.append(
                Violation(
                    path=f"{path_prefix}.adjustment",
                    message="needs_validation rating must not carry severity adjustment",
                    rule_id="rating_pending_adjustment_forbidden",
                )
            )
        val_prio = rating.get("validation_priority")
        expected_vp = calculate_validation_priority(impact, exploitability)
        if val_prio != expected_vp:
            violations.append(
                Violation(
                    path=f"{path_prefix}.validation_priority",
                    message=f"expected '{expected_vp}', got '{val_prio}'",
                    rule_id="rating_validation_priority",
                )
            )
        if "final_severity" in rating and final_sev != expected_sev:
            violations.append(
                Violation(
                    path=f"{path_prefix}.final_severity",
                    message=f"must match calculated_severity '{expected_sev}' on pending rating",
                    rule_id="rating_unadjusted_sev",
                )
            )
        return
    else:
        calc_urg = rating.get("calculated_urgency")
        if calc_urg != expected_urg:
            violations.append(
                Violation(
                    path=f"{path_prefix}.calculated_urgency",
                    message=f"expected '{expected_urg}', got '{calc_urg}'",
                    rule_id="rating_urgency",
                )
            )

    if adjustment:
        if not isinstance(adjustment, dict):
            violations.append(
                Violation(path=f"{path_prefix}.adjustment", message="adjustment must be an object", rule_id="rating_adjustment")
            )
            return
        if not adjustment.get("operator") or not adjustment.get("reason"):
            violations.append(
                Violation(
                    path=f"{path_prefix}.adjustment",
                    message="adjustment requires non-empty operator and reason",
                    rule_id="rating_adjustment_audit",
                )
            )
        if final_sev not in SEVERITY_ORDER:
            violations.append(
                Violation(path=f"{path_prefix}.final_severity", message=f"invalid final_severity '{final_sev}'", rule_id="rating_adjustment")
            )
            return
        diff = SEVERITY_ORDER.index(final_sev) - SEVERITY_ORDER.index(expected_sev)
        direction = adjustment.get("direction")
        if (direction == "up" and diff != 1) or (direction == "down" and diff != -1) or direction not in ("up", "down"):
            violations.append(
                Violation(
                    path=f"{path_prefix}.adjustment",
                    message=f"adjustment direction '{direction}' must move exactly +/-1 grade (diff={diff})",
                    rule_id="rating_adjustment_delta",
                )
            )
        if is_confirmed:
            expected_final_urg = calculate_urgency(final_sev, exploitability)
            if final_urg != expected_final_urg:
                violations.append(
                    Violation(
                        path=f"{path_prefix}.final_urgency",
                        message=f"must be recalculated to '{expected_final_urg}' after adjustment, got '{final_urg}'",
                        rule_id="rating_recalc_urgency",
                    )
                )
    else:
        if final_sev != expected_sev:
            violations.append(
                Violation(
                    path=f"{path_prefix}.final_severity",
                    message=f"must match calculated_severity '{expected_sev}' without adjustment",
                    rule_id="rating_unadjusted_sev",
                )
            )
        if is_confirmed and final_urg != expected_urg:
            violations.append(
                Violation(
                    path=f"{path_prefix}.final_urgency",
                    message=f"must match calculated_urgency '{expected_urg}' without adjustment",
                    rule_id="rating_unadjusted_urg",
                )
            )


def _check_finding(finding: Any, ctx: Dict[str, Any], violations: List[Violation]) -> None:
    if not isinstance(finding, dict):
        violations.append(Violation(path="$", message="finding must be an object", rule_id="finding_type"))
        return

    current_run_id = ctx.get("current_run_id")
    if current_run_id:
        _check_run_references(finding, str(current_run_id), "finding", violations)

    manifest = ctx.get("manifest") or {}
    manifest_files: Dict[str, Dict[str, Any]] = {}
    if isinstance(manifest, dict):
        for mf in manifest.get("files") or []:
            if isinstance(mf, dict) and mf.get("path"):
                manifest_files[mf["path"]] = mf

    snapshot_root_raw = ctx.get("snapshot_root")
    snapshot_root = Path(snapshot_root_raw) if snapshot_root_raw else None
    file_reader = ctx.get("file_reader")
    run_dir_raw = ctx.get("run_dir")
    run_dir = Path(run_dir_raw) if run_dir_raw else None
    prove_exists_fn = ctx.get("prove_exists_fn")

    verdict = finding.get("verdict")
    evidence_level = finding.get("evidence_level")

    if verdict not in CLOSED_VERDICT_LEVEL_MATRIX:
        violations.append(
            Violation(path="finding.verdict", message=f"invalid verdict '{verdict}'", rule_id="invalid_verdict")
        )
    if evidence_level not in ("E1", "E2", "E3"):
        violations.append(
            Violation(
                path="finding.evidence_level",
                message=f"invalid evidence_level '{evidence_level}', must be E1/E2/E3",
                rule_id="invalid_evidence_level",
            )
        )
    if verdict in CLOSED_VERDICT_LEVEL_MATRIX and evidence_level in ("E1", "E2", "E3"):
        allowed_levels = CLOSED_VERDICT_LEVEL_MATRIX[verdict]
        if evidence_level not in allowed_levels:
            violations.append(
                Violation(
                    path="finding.evidence_level",
                    message=f"verdict '{verdict}' cannot pair with evidence_level '{evidence_level}'; allowed {list(allowed_levels)}",
                    rule_id="verdict_evidence_matrix",
                )
            )

    # Check monotonic evidence_history continuity and terminal level if supplied
    history = finding.get("evidence_history")
    if isinstance(history, list):
        prev_to: Optional[str] = None
        last_to: Optional[str] = None
        for idx, tr in enumerate(history):
            if not isinstance(tr, dict):
                violations.append(
                    Violation(
                        path=f"finding.evidence_history[{idx}]",
                        message="transition record must be an object",
                        rule_id="evidence_transition",
                    )
                )
                continue
            pair = (tr.get("from_level"), tr.get("to_level"))
            if pair not in ALLOWED_EVIDENCE_TRANSITIONS:
                violations.append(
                    Violation(
                        path=f"finding.evidence_history[{idx}]",
                        message=f"illegal evidence transition {pair[0]} -> {pair[1]}",
                        rule_id="evidence_monotonic_transition",
                    )
                )
            if prev_to is not None and pair[0] != prev_to:
                violations.append(
                    Violation(
                        path=f"finding.evidence_history[{idx}].from_level",
                        message=f"evidence_history discontinuity: previous to_level '{prev_to}' != '{pair[0]}'",
                        rule_id="evidence_history_discontinuous",
                    )
                )
            prev_to = pair[1] if isinstance(pair[1], str) else None
            last_to = prev_to
        if history and last_to is not None and evidence_level in ("E1", "E2", "E3") and last_to != evidence_level:
            violations.append(
                Violation(
                    path="finding.evidence_history",
                    message=f"evidence_history terminal level '{last_to}' does not match evidence_level '{evidence_level}'",
                    rule_id="evidence_history_mismatch",
                )
            )

    # Provenance & E1->E2 independent attempt + acyclicity
    provenance = finding.get("provenance")
    finding_id = finding.get("finding_id", "")
    if not isinstance(provenance, dict):
        violations.append(
            Violation(path="finding.provenance", message="provenance must be an object", rule_id="provenance_type")
        )
        provenance = {}
    candidates = provenance.get("candidates") or []
    if isinstance(candidates, list) and finding_id and finding_id in candidates:
        violations.append(
            Violation(
                path="finding.provenance.candidates",
                message=f"cycle detected in provenance: '{finding_id}' references itself",
                rule_id="provenance_cycle",
            )
        )

    verify_attempt = provenance.get("verify_attempt_id") or ""
    hunt_attempts = set(provenance.get("hunt_attempt_ids") or [])
    if ctx.get("hunt_attempt_id"):
        hunt_attempts.add(str(ctx["hunt_attempt_id"]))

    if evidence_level in ("E2", "E3"):
        if not verify_attempt:
            violations.append(
                Violation(
                    path="finding.provenance.verify_attempt_id",
                    message=f"evidence_level '{evidence_level}' requires non-empty independent verify_attempt_id",
                    rule_id="independent_verify_attempt",
                )
            )
        elif verify_attempt in hunt_attempts:
            violations.append(
                Violation(
                    path="finding.provenance.verify_attempt_id",
                    message=f"self-verification prohibited: verify_attempt_id '{verify_attempt}' matches hunt attempt",
                    rule_id="self_verify_same_attempt",
                )
            )

    # E3 sole producer invariant
    if evidence_level == "E3":
        prove_rec = finding.get("prove_record")
        prove_tasks = provenance.get("prove_tasks") or []
        if not isinstance(prove_rec, dict) or prove_rec.get("sandbox_verified") is not True:
            violations.append(
                Violation(
                    path="finding.prove_record",
                    message="E3 requires valid ProveRecord with sandbox_verified=true (S4 is sole E3 producer)",
                    rule_id="e3_requires_prove_record",
                )
            )
        else:
            checks = prove_rec.get("sandbox_checks") or {}
            for req_chk in ("no_network", "readonly_target", "tmpdir_only", "resource_caps"):
                if checks.get(req_chk) is not True:
                    violations.append(
                        Violation(
                            path=f"finding.prove_record.sandbox_checks.{req_chk}",
                            message=f"E3 requires OS sandbox check '{req_chk}' == true",
                            rule_id="e3_sandbox_check",
                        )
                    )
            if finding_id and prove_rec.get("finding_id") and prove_rec.get("finding_id") != finding_id:
                violations.append(
                    Violation(
                        path="finding.prove_record.finding_id",
                        message=f"prove_record.finding_id '{prove_rec.get('finding_id')}' does not match finding_id '{finding_id}'",
                        rule_id="e3_finding_id_mismatch",
                    )
                )
            prove_att = str(prove_rec.get("attempt_id") or "").strip()
            if not prove_att:
                violations.append(
                    Violation(
                        path="finding.prove_record.attempt_id",
                        message="E3 requires non-empty prove_record.attempt_id",
                        rule_id="e3_attempt_missing",
                    )
                )
            elif prove_att in hunt_attempts or (verify_attempt and prove_att == verify_attempt):
                violations.append(
                    Violation(
                        path="finding.prove_record.attempt_id",
                        message=f"E3 prove_record.attempt_id '{prove_att}' must be independent of hunt/verify attempts",
                        rule_id="e3_attempt_not_independent",
                    )
                )
            os_probe = prove_rec.get("os_probe")
            if os_probe is not None:
                if not isinstance(os_probe, dict) or os_probe.get("mode") not in ("measured", "executor_attested"):
                    violations.append(
                        Violation(
                            path="finding.prove_record.os_probe.mode",
                            message="prove_record.os_probe.mode must be 'measured' or 'executor_attested'",
                            rule_id="e3_os_probe_invalid",
                        )
                    )
            out_sha = prove_rec.get("output_sha256")
            if out_sha is not None and (not isinstance(out_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", out_sha)):
                violations.append(
                    Violation(
                        path="finding.prove_record.output_sha256",
                        message="prove_record.output_sha256 must be a 64-char lowercase hex SHA-256",
                        rule_id="e3_output_sha256_invalid",
                    )
                )
            art_path = prove_rec.get("artifact_path", "")
            if not art_path:
                violations.append(
                    Violation(
                        path="finding.prove_record.artifact_path",
                        message="E3 requires prove_record.artifact_path (prove/<id>.json)",
                        rule_id="e3_artifact_missing",
                    )
                )
            elif prove_exists_fn is not None:
                if not prove_exists_fn(art_path):
                    violations.append(
                        Violation(
                            path="finding.prove_record.artifact_path",
                            message=f"E3 prove artifact '{art_path}' does not exist on disk",
                            rule_id="e3_artifact_missing",
                        )
                    )
            elif run_dir is not None:
                run_root = Path(run_dir).resolve()
                art_candidate = (run_root / art_path).resolve()
                try:
                    art_candidate.relative_to(run_root)
                except ValueError:
                    violations.append(
                        Violation(
                            path="finding.prove_record.artifact_path",
                            message=f"E3 prove artifact '{art_path}' escapes run_dir {run_dir}",
                            rule_id="e3_artifact_escape",
                        )
                    )
                else:
                    if not art_candidate.is_file():
                        violations.append(
                            Violation(
                                path="finding.prove_record.artifact_path",
                                message=f"E3 prove artifact '{art_path}' does not exist in {run_dir}",
                                rule_id="e3_artifact_missing",
                            )
                        )
        if not prove_tasks:
            violations.append(
                Violation(
                    path="finding.provenance.prove_tasks",
                    message="E3 requires at least one linked Prove task in provenance.prove_tasks",
                    rule_id="e3_requires_prove_task",
                )
            )

    # Deterministic 4-tuple fingerprint validation (required on full finding;
    # optional on worker_result.records[] verify_decision where service derives it).
    fp = finding.get("fingerprint")
    if not isinstance(fp, dict):
        if ctx.get("require_fingerprint", True):
            violations.append(
                Violation(
                    path="finding.fingerprint",
                    message="finding requires a fingerprint object with algo='sha256' and 4-tuple fields",
                    rule_id="fingerprint_missing",
                )
            )
    else:
        issue_id = str(fp.get("issue_id", ""))
        sink_path = str(fp.get("normalized_sink_path", ""))
        sink_sym = str(fp.get("normalized_sink_symbol", ""))
        src_kind = str(fp.get("source_kind", ""))
        if fp.get("algo") != "sha256" or not issue_id or not sink_path:
            violations.append(
                Violation(
                    path="finding.fingerprint",
                    message="fingerprint requires algo='sha256', issue_id, and normalized_sink_path",
                    rule_id="fingerprint_fields",
                )
            )
        else:
            expected_digest = compute_finding_fingerprint(issue_id, sink_path, sink_sym, src_kind)
            if fp.get("digest") != expected_digest:
                violations.append(
                    Violation(
                        path="finding.fingerprint.digest",
                        message=f"fingerprint digest mismatch (expected {expected_digest})",
                        rule_id="fingerprint_digest",
                    )
                )

    # Verdict-specific semantics & anchor rules
    if verdict == "confirmed":
        for req in ("title", "issue", "languages", "source", "sink", "steps", "remediation", "rating"):
            if not finding.get(req):
                violations.append(
                    Violation(
                        path=f"finding.{req}",
                        message=f"confirmed finding requires non-empty '{req}'",
                        rule_id="confirmed_required_field",
                    )
                )
        steps = finding.get("steps") or []
        if not isinstance(steps, list) or len(steps) < 2:
            violations.append(
                Violation(
                    path="finding.steps",
                    message="confirmed finding trace must contain at least 2 steps (source and sink)",
                    rule_id="confirmed_steps_length",
                )
            )
        else:
            if steps[0].get("role") != "source":
                violations.append(
                    Violation(path="finding.steps[0].role", message="trace must start with role 'source'", rule_id="steps_order")
                )
            if steps[-1].get("role") != "sink":
                violations.append(
                    Violation(path=f"finding.steps[{len(steps)-1}].role", message="trace must end with role 'sink'", rule_id="steps_order")
                )

        if finding.get("rating"):
            _check_rating(finding["rating"], is_confirmed=True, violations=violations, path_prefix="finding.rating")

        # E2/E3 confirmed findings require strong verifiable anchor(s)
        anchors = finding.get("anchors") or []
        if anchors:
            for idx, anc in enumerate(anchors):
                _check_anchor(
                    anc,
                    f"finding.anchors[{idx}]",
                    manifest_files,
                    require_symbol=True,
                    snapshot_root=snapshot_root,
                    file_reader=file_reader,
                    violations=violations,
                )
        else:
            # Verify source + sink endpoints act as strong anchors when anchors list not separately populated
            src = finding.get("source")
            snk = finding.get("sink")
            if isinstance(src, dict) and src.get("path"):
                _check_anchor(
                    {
                        "path": src.get("path", ""),
                        "line_start": src.get("line", 0),
                        "line_end": src.get("line", 0),
                        "symbol": src.get("symbol", ""),
                    },
                    "finding.source",
                    manifest_files,
                    require_symbol=True,
                    snapshot_root=snapshot_root,
                    file_reader=file_reader,
                    violations=violations,
                )
            if isinstance(snk, dict) and snk.get("path"):
                _check_anchor(
                    {
                        "path": snk.get("path", ""),
                        "line_start": snk.get("line", 0),
                        "line_end": snk.get("line", 0),
                        "symbol": snk.get("symbol", ""),
                    },
                    "finding.sink",
                    manifest_files,
                    require_symbol=True,
                    snapshot_root=snapshot_root,
                    file_reader=file_reader,
                    violations=violations,
                )
            if not (isinstance(src, dict) and isinstance(snk, dict) and src.get("path") and snk.get("path")):
                violations.append(
                    Violation(
                        path="finding.anchors",
                        message="E2/E3 confirmed finding requires verifiable anchors or source/sink anchors with symbol",
                        rule_id="e2_missing_strong_anchor",
                    )
                )

    elif verdict == "needs_validation":
        blockers = finding.get("blockers")
        if not isinstance(blockers, list) or not blockers:
            violations.append(
                Violation(
                    path="finding.blockers",
                    message="needs_validation finding requires non-empty blockers list",
                    rule_id="pending_blockers_required",
                )
            )
        else:
            for idx, b in enumerate(blockers):
                if b not in ALLOWED_BLOCKERS:
                    violations.append(
                        Violation(
                            path=f"finding.blockers[{idx}]",
                            message=f"blocker '{b}' must be in closed enum {list(ALLOWED_BLOCKERS)}",
                            rule_id="pending_blocker_enum",
                        )
                    )
        val_plan = finding.get("validation_plan")
        if not isinstance(val_plan, str) or not val_plan.strip():
            violations.append(
                Violation(
                    path="finding.validation_plan",
                    message="needs_validation finding requires non-empty validation_plan",
                    rule_id="pending_plan_required",
                )
            )
        if finding.get("rating"):
            _check_rating(finding["rating"], is_confirmed=False, violations=violations, path_prefix="finding.rating")

    elif verdict == "rejected":
        ce = finding.get("counter_evidence")
        if not isinstance(ce, dict) or (not ce.get("rationale") and not ce.get("reason")):
            violations.append(
                Violation(
                    path="finding.counter_evidence",
                    message="rejected finding requires counter_evidence with rationale or reason",
                    rule_id="rejected_rationale_required",
                )
            )
        else:
            ce_anchors = ce.get("anchors") or []
            if not isinstance(ce_anchors, list) or not ce_anchors:
                violations.append(
                    Violation(
                        path="finding.counter_evidence.anchors",
                        message="rejected finding requires at least one verifiable counter_evidence anchor",
                        rule_id="rejected_anchor_required",
                    )
                )
            else:
                for idx, anc in enumerate(ce_anchors):
                    _check_anchor(
                        anc,
                        f"finding.counter_evidence.anchors[{idx}]",
                        manifest_files,
                        require_symbol=(evidence_level == "E2"),
                        snapshot_root=snapshot_root,
                        file_reader=file_reader,
                        violations=violations,
                    )

    elif verdict == "unverified":
        if not finding.get("unverified_reason"):
            violations.append(
                Violation(
                    path="finding.unverified_reason",
                    message="unverified finding requires non-empty unverified_reason",
                    rule_id="unverified_reason_required",
                )
            )


def _check_worker_result(result: Any, ctx: Dict[str, Any], violations: List[Violation]) -> None:
    if not isinstance(result, dict):
        violations.append(Violation(path="$", message="worker_result must be an object", rule_id="worker_result_type"))
        return

    current_run_id = ctx.get("current_run_id")
    if current_run_id:
        _check_run_references(result, str(current_run_id), "worker_result", violations)

    manifest = ctx.get("manifest") or {}
    manifest_files: Dict[str, Dict[str, Any]] = {}
    if isinstance(manifest, dict):
        for mf in manifest.get("files") or []:
            if isinstance(mf, dict) and mf.get("path"):
                manifest_files[mf["path"]] = mf

    for c_idx, obs in enumerate(result.get("coverage") or []):
        for r_idx, rng in enumerate(obs.get("ranges") or []):
            if not isinstance(rng, dict):
                continue
            _check_anchor(
                {
                    "path": rng.get("path", ""),
                    "line_start": rng.get("line_start", 0),
                    "line_end": rng.get("line_end", 0),
                },
                f"worker_result.coverage[{c_idx}].ranges[{r_idx}]",
                manifest_files,
                require_symbol=False,
                snapshot_root=None,
                file_reader=None,
                violations=violations,
            )

    if result.get("kind") == "verify" or ctx.get("expected_kind") == "verify":
        for rec_idx, rec in enumerate(result.get("records") or []):
            if isinstance(rec, dict) and "verdict" in rec and "finding_id" in rec:
                sub_ctx = dict(ctx)
                sub_ctx["require_fingerprint"] = False
                if result.get("attempt_id") and not rec.get("provenance", {}).get("verify_attempt_id"):
                    rec_copy = copy.deepcopy(rec)
                    rec_copy.setdefault("provenance", {})["verify_attempt_id"] = result["attempt_id"]
                else:
                    rec_copy = rec
                sub_violations: List[Violation] = []
                _check_finding(rec_copy, sub_ctx, sub_violations)
                for v in sub_violations:
                    violations.append(
                        Violation(
                            path=f"worker_result.records[{rec_idx}].{v.path}",
                            message=v.message,
                            rule_id=v.rule_id,
                        )
                    )

    # cards_cited enforcement (live-run lesson: three runs recorded zero
    # citations across two instruction generations -- instructed-but-optional
    # envelope fields are systematically ignored, so the requirement lives in
    # the validator with a closed-set membership check that makes fabrication
    # mechanically detectable). "other:<tag>" is always available so the rule
    # is honestly satisfiable even when no card applies.
    kind = str(result.get("kind") or ctx.get("expected_kind") or "")
    if kind in ("hunt", "verify", "recon"):
        cited = result.get("cards_cited")
        if not isinstance(cited, list) or not cited:
            violations.append(
                Violation(
                    path="worker_result.cards_cited",
                    message=(
                        "cards_cited is required for this kind: cite card ids from the "
                        "Primary/Base Language Index in your packet, or \"other:<tag>\" when "
                        "no card applies"
                    ),
                    rule_id="cards_cited_required",
                )
            )
        else:
            id_re = re.compile(r"^[a-z]+-[0-9]{2}$")
            allowed = ctx.get("allowed_card_ids")
            for c_idx, cid in enumerate(cited):
                token = str(cid).strip()
                if token.startswith("other:") and len(token) > len("other:"):
                    continue
                if not id_re.match(token):
                    violations.append(
                        Violation(
                            path=f"worker_result.cards_cited[{c_idx}]",
                            message=(
                                f"card id '{token}' must look like '<lang>-<nn>' (e.g. cpp-01) "
                                "or be an \"other:<tag>\" entry"
                            ),
                            rule_id="cards_cited_id_format",
                        )
                    )
                elif allowed is not None and token not in allowed:
                    violations.append(
                        Violation(
                            path=f"worker_result.cards_cited[{c_idx}]",
                            message=(
                                f"card id '{token}' is not in the active catalog -- use ids "
                                "from the Primary/Base Language Index in your packet"
                            ),
                            rule_id="cards_cited_unknown_id",
                        )
                    )


def semantic_check(kind: str, instance: Any, ctx: Optional[Dict[str, Any]] = None) -> List[Violation]:
    """Run domain semantic checks for `kind` returning structured `list[Violation]`."""
    context = dict(ctx or {})
    violations: List[Violation] = []
    if kind == "finding":
        _check_finding(instance, context, violations)
    elif kind == "worker_result":
        _check_worker_result(instance, context, violations)
    elif kind == "rating":
        _check_rating(instance, bool(context.get("is_confirmed", True)), violations)
    elif kind == "anchor":
        manifest_files = {}
        manifest = context.get("manifest") or {}
        if isinstance(manifest, dict):
            for mf in manifest.get("files") or []:
                if isinstance(mf, dict) and mf.get("path"):
                    manifest_files[mf["path"]] = mf
        _check_anchor(
            instance,
            "anchor",
            manifest_files,
            require_symbol=bool(context.get("require_symbol", False)),
            snapshot_root=Path(context["snapshot_root"]) if context.get("snapshot_root") else None,
            file_reader=context.get("file_reader"),
            violations=violations,
        )
    elif kind in ("run_config", "run_state", "snapshot_manifest", "unit", "task_spec", "dossier_export"):
        if context.get("current_run_id"):
            _check_run_references(instance, str(context["current_run_id"]), kind, violations)
    else:
        violations.append(Violation(path="$", message=f"unknown semantic_check kind '{kind}'", rule_id="unknown_kind"))
    return violations


class SemanticValidator:
    """Object-oriented semantic validation facade preserving v1 constructor conveniences."""

    def __init__(
        self,
        manifest: Optional[Dict[str, Any]] = None,
        current_run_id: Optional[str] = None,
        snapshot_root: Optional[Path] = None,
        file_reader: Optional[Callable[[str], Optional[str]]] = None,
    ) -> None:
        self.manifest = manifest
        self.current_run_id = current_run_id
        self.snapshot_root = snapshot_root
        self.file_reader = file_reader

    def _ctx(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {
            "manifest": self.manifest,
            "current_run_id": self.current_run_id,
            "snapshot_root": self.snapshot_root,
            "file_reader": self.file_reader,
        }
        if extra:
            ctx.update(extra)
        return ctx

    def check_finding(self, finding: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> List[Violation]:
        return semantic_check("finding", finding, self._ctx(ctx))

    def validate_run_references(self, obj: Any, current_run_id: Optional[str] = None, path: str = "obj") -> None:
        """Public one-shot surface over `_check_run_references` (Q8-5 note: the
        production ingestion path calls the internal helper directly inside
        validate_worker_result/validate_finding; this wrapper exists for
        embedders and the STR evidence tests)."""
        target_run = current_run_id if current_run_id is not None else self.current_run_id
        if not target_run:
            return
        violations: List[Violation] = []
        _check_run_references(obj, target_run, path, violations)
        if violations:
            raise ValidationRejected(violations[0].message, violations=violations)

    def validate_anchor(
        self,
        anchor: Dict[str, Any],
        path_prefix: str = "anchor",
        *,
        require_symbol: bool = False,
    ) -> None:
        """Public one-shot surface over `_check_anchor` (Q8-5 note: production
        finding/worker_result validation invokes the internal checker at five
        call sites; this wrapper is the embedder/test entry point pinning the
        anchor semantics)."""
        violations = semantic_check("anchor", anchor, self._ctx({"require_symbol": require_symbol}))
        if violations:
            raise ValidationRejected(f"{path_prefix}: {violations[0].message}", violations=violations)

    def validate_rating(self, rating: Dict[str, Any], is_confirmed: bool) -> None:
        """Public one-shot surface over `_check_rating` (Q8-5 note: the
        production path validates rating inside finding ingestion via the same
        internal checker; this wrapper pins the I×X enum semantics for
        embedders/tests)."""
        violations = semantic_check("rating", rating, {"is_confirmed": is_confirmed})
        if violations:
            raise ValidationRejected(violations[0].message, violations=violations)

    def validate_finding(self, finding: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> None:
        violations = self.check_finding(finding, ctx)
        if violations:
            raise ValidationRejected(
                f"Finding '{finding.get('finding_id', '?')}' failed semantic validation with {len(violations)} violation(s)",
                violations=violations,
            )
