#!/usr/bin/env python3
"""polyglot-audit CLI (v2.1) - Thin Command-Line Interface delegating strictly to AuditService.

Converged 12-command CLI surface (`SOFTWARE_DESIGN_V2_1.md §2.2`, `SWR21-017`):
- Commands: guide, doctor, prepare, run, next, submit, status, pause, resume, finalize, report, mcp.
- Strictly zero direct SQLite / ledger / hosts imports (enforced by `contracts.dag_guard`).
- Output format: `--format json|human` (`json` default), JSON envelope `schema_version="2.1"`.
- Exit codes: 0 success, 1 internal/corrupt, 2 usage/config/version mismatch, 3 state/lock/budget,
              4 validation/gate rejection, 5 env/path/fs/probe/sandbox/host auth, 130 SIGINT.
- Secret-bearing CLI arguments (`--api-key`, `--token`, `--claim-token`, `--secret`) rejected cleanly.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path
from typing import Any, Dict, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from auditkit.app.service import AuditService  # noqa: E402
from auditkit.contracts.errors import AuditError, InvalidInputError, get_exit_code  # noqa: E402

SKILL_DIR = SCRIPT_DIR.parent
PAUSE_REASON_MAX_CHARS = 256
_KV_WIDTH = 24
_FORBIDDEN_CREDENTIAL_FLAGS = ("--api-key", "--token", "--claim-token", "--secret", "--password")
_FORMAT_HELP = "Output format: 'json' envelope (default) or 'human' compact text"


def _add_format_argument(parser: argparse.ArgumentParser, choices: tuple = ("json", "human")) -> None:
    help_text = "Output format; MCP wire protocol is fixed JSON-RPC 2.0" if list(choices) == ["json"] else _FORMAT_HELP
    parser.add_argument("--format", choices=list(choices), default="json", help=help_text)


def emit_json_success(value: Dict[str, Any]) -> None:
    envelope = {"schema_version": "2.1", "ok": True, "value": value}
    sys.stdout.write(json.dumps(envelope, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def emit_json_error(
    code: str,
    message: str,
    retryable: bool = False,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    envelope = {
        "schema_version": "2.1",
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": details or {},
        },
    }
    sys.stdout.write(json.dumps(envelope, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _human_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _human_kv(key: str, value: Any) -> str:
    return f"{key}:".ljust(_KV_WIDTH) + _human_scalar(value)


def _human_nested(obj: Any, indent: str = "  ") -> str:
    body = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True)
    return "\n".join(indent + line for line in body.splitlines())


def _render_remaining(lines: list, value: Dict[str, Any], consumed: set) -> list:
    for key, val in value.items():
        if key in consumed:
            continue
        if isinstance(val, (dict, list)):
            if not val:
                lines.append(_human_kv(key, "[]" if isinstance(val, list) else "{}"))
            else:
                lines.append(f"{key}:")
                lines.append(_human_nested(val, "  "))
        else:
            lines.append(_human_kv(key, val))
    return lines


def render_human_generic(value: Dict[str, Any]) -> str:
    return "\n".join(_render_remaining([], value, set()))


def render_human_status(value: Dict[str, Any]) -> str:
    lines = [
        _human_kv("run_id", value.get("run_id")),
        _human_kv("snapshot_id", value.get("snapshot_id")),
        _human_kv("state", value.get("state")),
        _human_kv("revision", value.get("revision")),
    ]
    tasks = value.get("tasks") or {}
    lines.append("tasks:")
    if tasks:
        lines.extend(f"  {st}: {cnt}" for st, cnt in sorted(tasks.items()))
    else:
        lines.append("  (none)")
    budgets = value.get("budgets") or []
    lines.append("budgets:")
    if budgets:
        for b in budgets:
            label = b.get("bucket_id") or b.get("dimension") or "?"
            lines.append(
                f"  {label}: limit={_human_scalar(b.get('limit'))} "
                f"settled={_human_scalar(b.get('settled'))} "
                f"reserved={_human_scalar(b.get('reserved'))} "
                f"mode={_human_scalar(b.get('mode'))} "
                f"availability={_human_scalar(b.get('availability'))}"
            )
    else:
        lines.append("  (none)")
    return "\n".join(
        _render_remaining(lines, value, {"run_id", "snapshot_id", "state", "revision", "tasks", "budgets"})
    )


def render_human_finalize(value: Dict[str, Any]) -> str:
    lines = [
        _human_kv("run_id", value.get("run_id")),
        _human_kv("final_state", value.get("final_state")),
        _human_kv("generation_id", value.get("generation_id")),
        "gates:",
    ]
    gates = value.get("gates") or {}
    lines.extend(
        [f"  {k}: {_human_scalar(gates[k])}" for k in sorted(gates)] if gates else ["  (none)"]
    )
    reasons = value.get("incomplete_reasons") or []
    lines.append("incomplete_reasons:")
    lines.extend([f"  - {r}" for r in reasons] if reasons else ["  (none)"])
    unverified = value.get("unverified") or []
    lines.append(f"unverified_findings: {len(unverified)}")
    gaps = value.get("coverage_gaps") or []
    lines.append(f"coverage_gaps: {len(gaps)}")
    if gaps:
        lines.append(_human_nested(gaps, "  "))
    return "\n".join(
        _render_remaining(
            lines,
            value,
            {"run_id", "final_state", "generation_id", "gates", "incomplete_reasons", "unverified", "coverage_gaps"},
        )
    )


def render_human_report(value: Dict[str, Any]) -> str:
    body = value.get("report_md") or ""
    lines = [
        _human_kv("generation_id", value.get("generation_id")),
        _human_kv("report_md_chars", len(body)),
        _human_kv("report_md_lines", len(body.splitlines())),
        "",
        "---",
        body.rstrip("\n"),
        "---",
    ]
    return "\n".join(_render_remaining(lines, value, {"generation_id", "report_md"}))


def render_human_pause(value: Dict[str, Any]) -> str:
    attempts = value.get("in_flight_attempt_ids") or []
    lines = [
        (
            f"paused {_human_scalar(value.get('run_id'))} at revision "
            f"{_human_scalar(value.get('revision'))} (in_flight: "
            f"{_human_scalar(value.get('in_flight_tasks'))} task(s); attempt_ids: "
            f"{', '.join(attempts) if attempts else 'none'})"
        ),
        _human_kv("run_id", value.get("run_id")),
        _human_kv("state", value.get("state")),
        _human_kv("revision", value.get("revision")),
        _human_kv("in_flight_tasks", value.get("in_flight_tasks")),
        _human_kv("in_flight_attempt_ids", json.dumps(attempts, ensure_ascii=False)),
    ]
    return "\n".join(
        _render_remaining(
            lines,
            value,
            {"run_id", "state", "revision", "in_flight_tasks", "in_flight_attempt_ids"},
        )
    )


def render_human_run(value: Dict[str, Any]) -> str:
    lines = [
        f"run {_human_scalar(value.get('run_id'))} -> state={_human_scalar(value.get('state'))} mode={_human_scalar(value.get('mode'))}",
    ]
    if value.get("message"):
        lines.append(str(value["message"]))
    for key in ("concurrency", "queued_tasks"):
        if key in value:
            lines.append(_human_kv(key, value[key]))
    steps = value.get("next_steps") or []
    if steps:
        lines.append("next_steps:")
        lines.extend(f"  - {s}" for s in steps)
    if "dispatch" in value:
        lines.append("dispatch:")
        lines.append(_human_nested(value["dispatch"], "  "))
    return "\n".join(
        _render_remaining(
            lines,
            value,
            {"run_id", "state", "mode", "message", "next_steps", "concurrency", "queued_tasks", "dispatch"},
        )
    )


_HUMAN_RENDERERS = {
    "status": render_human_status,
    "finalize": render_human_finalize,
    "report": render_human_report,
    "pause": render_human_pause,
    "run": render_human_run,
}


def render_human_error(
    code: str,
    message: str,
    retryable: bool = False,
    details: Optional[Dict[str, Any]] = None,
) -> str:
    lines = [f"ERROR {code}: {message}", f"  retryable: {'true' if retryable else 'false'}"]
    if details:
        lines.append("  details:")
        lines.append(_human_nested(details, "    "))
    return "\n".join(lines)


def emit_result(value: Dict[str, Any], fmt: str, command: str) -> None:
    if fmt == "human":
        renderer = _HUMAN_RENDERERS.get(command, render_human_generic)
        sys.stdout.write(renderer(value) + "\n")
        sys.stdout.flush()
    else:
        emit_json_success(value)


def emit_failure(
    code: str,
    message: str,
    retryable: bool = False,
    details: Optional[Dict[str, Any]] = None,
    fmt: str = "json",
) -> None:
    if fmt == "human":
        sys.stdout.write(render_human_error(code, message, retryable, details) + "\n")
        sys.stdout.flush()
    else:
        emit_json_error(code, message, retryable, details)


def _check_no_credential_flags(argv: list[str]) -> Optional[str]:
    for token in argv:
        flag = token.split("=", 1)[0]
        if flag in _FORBIDDEN_CREDENTIAL_FLAGS:
            return flag
    return None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit",
        description="polyglot-audit (v2.1): Universal source code security audit CLI (12 commands)",
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Sub-commands")

    # 1. guide
    p_guide = subparsers.add_parser("guide", help="Read-only lightweight security Q&A")
    p_guide.add_argument("--query", required=True, help="Security question or topic")
    p_guide.add_argument("--language", default="python", help="Target language")
    p_guide.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_guide)

    # 2. doctor
    p_doc = subparsers.add_parser("doctor", help="Probe host capabilities, syntax tools, and isolation state")
    p_doc.add_argument("--host", choices=["claude", "codex", "session"], default=None)
    p_doc.add_argument("--probe", action="store_true", help="Perform active CLI version/capability probe")
    p_doc.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_doc)

    # 3. prepare
    p_prep = subparsers.add_parser("prepare", help="Validate roots & config, freeze/mount snapshot, plan S0, check G0")
    p_prep.add_argument("--target", required=True, help="Target repository directory")
    p_prep.add_argument("--run-dir", required=True, help="Output run directory")
    p_prep.add_argument("--config", required=True, help="Path to RunConfig JSON")
    p_prep.add_argument("--snapshot-from", default=None, help="Reuse read-only frozen snapshot from prior run directory")
    p_prep.add_argument("--link-prior-run", default=None, help="Link prior run directory for differential comparison")
    p_prep.add_argument("--enable-s4", action="store_true", default=False, help="Enable optional OS-sandboxed S4 dynamic proof")
    p_prep.add_argument(
        "--framework-pack",
        action="append",
        default=None,
        metavar="DIR",
        help="Mount an optional third-party framework knowledge extension pack (repeatable; adds to config.framework_packs)",
    )
    p_prep.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_prep)

    # 4. run
    p_run = subparsers.add_parser("run", help="Activate run and execute headless driver loop or in-session guidance")
    p_run.add_argument("--run-dir", required=True, help="Run directory")
    p_run.add_argument("--host", choices=["claude", "codex", "session"], default="session")
    p_run.add_argument("--concurrency", type=int, default=1)
    p_run.add_argument("--task-timeout", type=int, default=None)
    p_run.add_argument("--max-tasks", type=int, default=None)
    p_run.add_argument("--max-verify-tasks", type=int, default=None)
    p_run.add_argument("--enable-s4", action="store_true", default=False)
    p_run.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_run)

    # 5. next
    p_next = subparsers.add_parser("next", help="Claim next per-bucket batch (token omitted; writes 0600 claim.json)")
    p_next.add_argument("--run-dir", required=True, help="Run directory")
    p_next.add_argument("--batch", type=int, default=1, help="Batch size")
    p_next.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_next)

    # 6. submit
    p_sub = subparsers.add_parser("submit", help="Single-transaction worker result validation & submission")
    p_sub.add_argument("--run-dir", required=True, help="Run directory")
    p_sub.add_argument("--attempt", required=True, help="Claimed attempt_id")
    p_sub.add_argument("result_file", nargs="?", default="-", help="Path to worker result JSON or '-' for stdin")
    p_sub.add_argument(
        "--status",
        choices=("ok", "failed"),
        default="ok",
        help="Report a successful result (default) or a worker-side failure for this attempt (SD §3.2)",
    )
    p_sub.add_argument(
        "--reason",
        default=None,
        help="Short failure reason when --status failed (recorded in the attempt_failed event)",
    )
    p_sub.add_argument(
        "--no-retry",
        action="store_true",
        default=False,
        help="With --status failed: mark the task non-retryable (quarantined) instead of requeued",
    )
    p_sub.add_argument("--dry-run", action="store_true", default=False, help="Validate without committing to ledger")
    p_sub.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_sub)

    # 7. status
    p_stat = subparsers.add_parser("status", help="Read run status, coverage denominators, 3 buckets, and unknown capabilities")
    p_stat.add_argument("--run-dir", required=True, help="Run directory")
    p_stat.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_stat)

    # 8. pause
    p_pause = subparsers.add_parser("pause", help="Zero-hold pause via short lock or control/ inbox deposit")
    p_pause.add_argument("--run-dir", required=True, help="Run directory")
    p_pause.add_argument("--reason", default="user_requested")
    p_pause.add_argument(
        "--reclaim",
        action="store_true",
        default=False,
        help="In in-session mode (no long lock), immediately expire and release active claim leases",
    )
    p_pause.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_pause)

    # 9. resume
    p_res = subparsers.add_parser("resume", help="Verify integrity and resume paused run, --salvage, or --top-up budget")
    p_res.add_argument("--run-dir", required=True, help="Run directory")
    p_res.add_argument("--salvage", action="store_true", default=False, help="Rebuild corrupt ledger via event replay")
    p_res.add_argument("--top-up", default=None, help="Add quota to a bucket without changing state (<bucket>=<N>)")
    p_res.add_argument(
        "--cede-verify",
        type=int,
        default=None,
        metavar="N",
        help="Explicitly cede N idle tail bucket-2 (Verify) units to bucket 3; refused while Hunt/Verify work is pending",
    )
    p_res.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_res)

    # 10. finalize
    p_fin = subparsers.add_parser("finalize", help="Evaluate G1-G4 gates and publish atomic multi-generation dossier")
    p_fin.add_argument("--run-dir", required=True, help="Run directory")
    p_fin.add_argument("--adjudicate", default=None, help="Path to external adjudication JSON for E1->E2 upgrade")
    p_fin.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_fin)

    # 11. report
    p_rep = subparsers.add_parser("report", help="Read latest complete generation report, export format, or consolidate multiple runs")
    p_rep.add_argument("--run-dir", required=True, help="Run directory (or primary run directory when --merge-runs is set)")
    p_rep.add_argument("--export", choices=["sarif", "csv", "portable", "chains"], default=None)
    p_rep.add_argument(
        "--merge-runs",
        nargs="+",
        default=None,
        metavar="RUN_DIR",
        help="Consolidate findings & skill lessons across multiple partition run directories",
    )
    p_rep.add_argument(
        "--out-dir",
        default=None,
        help="Optional output directory to write FINAL-SECURITY-ISSUES.md and FINAL-LESSONS.md when using --merge-runs",
    )
    p_rep.add_argument("--json", action="store_true", default=True)
    _add_format_argument(p_rep)

    # 12. mcp
    p_mcp = subparsers.add_parser("mcp", help="Run JSON-RPC 2.0 MCP stdio server (4 tools)")
    p_mcp.add_argument("--run-dir", required=True, help="Run directory")
    _add_format_argument(p_mcp, choices=("json",))

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entrypoint delegating all business & persistence logic to `AuditService`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    def _sigint_handler(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGINT, _sigint_handler)
    except ValueError:
        pass  # non-main thread caller

    bad_flag = _check_no_credential_flags(raw_argv)
    if bad_flag:
        sys.stderr.write(f"ERROR: credential-bearing flag '{bad_flag}' is forbidden in argv\n")
        return 2

    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    if not args.subcommand:
        parser.print_help(sys.stderr)
        return 2

    app = AuditService(SKILL_DIR)

    try:
        if args.subcommand == "guide":
            res = app.guide(args.query, language=args.language)
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "doctor":
            caps = app.doctor(probe_cli=args.probe, host=args.host)
            emit_result({"capabilities": caps}, args.format, args.subcommand)
            return 0

        if args.subcommand == "prepare":
            cfg_path = Path(args.config)
            if not cfg_path.is_file():
                raise InvalidInputError(f"RunConfig file not found: {args.config}")
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise InvalidInputError(f"Invalid JSON in RunConfig '{args.config}': {exc}") from exc
            if args.enable_s4:
                cfg["enable_s4"] = True
            if args.framework_pack:
                cfg["framework_packs"] = list(cfg.get("framework_packs") or []) + list(args.framework_pack)
            res = app.prepare(
                args.target,
                args.run_dir,
                cfg,
                snapshot_from=args.snapshot_from,
                link_prior_run=args.link_prior_run,
            )
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "run":
            res = app.run(
                args.run_dir,
                host=args.host,
                concurrency=args.concurrency,
                task_timeout=args.task_timeout,
                max_tasks=args.max_tasks,
                max_verify_tasks=args.max_verify_tasks,
                enable_s4=args.enable_s4,
            )
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "next":
            claims = app.next_batch("", args.batch, run_dir=args.run_dir)
            st = app.status("", run_dir=args.run_dir)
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
            elif rem_pending > 0 and exhausted_buckets:
                stop_reason = "budget_exhausted"
                guidance = (
                    f"Queue NOT complete: {rem_pending} pending task(s) blocked by exhausted bucket(s) "
                    f"{exhausted_buckets}. Run `resume --top-up <bucket>=<N>` to finish full audit."
                )
            elif in_flight > 0:
                stop_reason = "waiting_in_flight"
                guidance = f"Waiting on {in_flight} active in-flight lease(s) ({rem_pending} pending)."
            else:
                stop_reason = "queue_drained"
                guidance = "All queued tasks completed (0 pending, 0 in-flight); ready for `finalize`."
            emit_result(
                {
                    "claims": claims,
                    "remaining_pending": rem_pending,
                    "in_flight": in_flight,
                    "budget_exhausted_buckets": exhausted_buckets,
                    "stop_reason": stop_reason,
                    "guidance": guidance,
                },
                args.format,
                args.subcommand,
            )
            return 0

        if args.subcommand == "submit":
            if args.status == "failed":
                res = app.report_attempt_failure(
                    "",
                    args.attempt,
                    run_dir=args.run_dir,
                    reason=args.reason,
                    retryable=not args.no_retry,
                    dry_run=args.dry_run,
                )
            else:
                result_arg = "-" if args.result_file == "-" else args.result_file
                res = app.submit(
                    "",
                    args.attempt,
                    result_arg,
                    run_dir=args.run_dir,
                    dry_run=args.dry_run,
                )
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "status":
            res = app.status("", run_dir=args.run_dir)
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "pause":
            if len(args.reason) > PAUSE_REASON_MAX_CHARS:
                raise InvalidInputError(
                    f"pause --reason exceeds {PAUSE_REASON_MAX_CHARS} characters (got {len(args.reason)})",
                    details={"limit": PAUSE_REASON_MAX_CHARS, "length": len(args.reason)},
                )
            res = app.pause("", run_dir=args.run_dir, reason=args.reason, reclaim=args.reclaim)
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "resume":
            res = app.resume(
                "",
                run_dir=args.run_dir,
                salvage=args.salvage,
                top_up=args.top_up,
                cede_verify=args.cede_verify,
            )
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "finalize":
            res = app.finalize("", run_dir=args.run_dir, adjudicate=args.adjudicate)
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "report":
            res = app.report(
                args.run_dir,
                export=args.export,
                merge_runs=args.merge_runs,
                out_dir=args.out_dir,
            )
            emit_result(res, args.format, args.subcommand)
            return 0

        if args.subcommand == "mcp":
            return app.serve_mcp(args.run_dir)

    except KeyboardInterrupt:
        emit_failure("INTERRUPTED", "Command interrupted by user (SIGINT)", retryable=True, fmt=args.format)
        return 130
    except AuditError as ae:
        emit_failure(ae.error_code, ae.message, ae.retryable, ae.details, fmt=args.format)
        return get_exit_code(ae)
    except Exception as ex:
        import traceback

        traceback.print_exc(file=sys.stderr)
        emit_failure("INTERNAL_ERROR", str(ex), retryable=False, fmt=args.format)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
