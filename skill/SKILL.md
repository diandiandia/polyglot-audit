---
name: polyglot-audit
description: Universal source code security audit skill (v2.1) for multi-language repositories. Supports static taint-reachability analysis across 16 languages with optional OS-sandboxed S4 dynamic proof.
---

# polyglot-audit (v2.1): Universal Source Code Security Audit Skill

## 1. Two Strictly Separated Modes

1. **`guide` Mode (Read-Only Q&A)**:
   - Answers security methodology and language-catalog questions without creating `<run-dir>`, SQLite ledgers, or audit artifacts.
   - Ambiguous requests (empty, too short, or lacking an actionable verb) return an explicit clarification prompt instead of launching an audit (`SWR21-017`).
   - Command: `python3 -I skill/scripts/audit.py guide --query "<question>" [--language <lang>]`

2. **`audit` Mode (Formal Ledger-Backed Workflow)**:
   - Requires three non-overlapping local POSIX directories (`target`, `skill/`, `<run-dir>`), explicit `RunConfig` (v2.1), and `safety_acceptance.user_approved: true`.
   - Freezes an immutable content-addressed snapshot (or reuses a verified snapshot via `--snapshot-from`), builds a `synchronous=FULL` SQLite WAL ledger, enforces `G0..G4` gates, and tracks dual coverage denominators (`snapshot_total` vs `plan_scoped_total`) and three isolated budget buckets (`bucket_1_hunt`, `bucket_2_verify`, `bucket_3_escalate`).

## 2. Security & Sandboxing Boundaries

- **Untrusted Inputs Explicitly Delimited**: Worker packets wrap snapshot code in `<untrusted_code>` and model-derived context (notes, edge descriptions, hunter hypotheses) in `<untrusted_derived>`.
- **Three-Root & Local POSIX Isolation**: Overlapping paths, traversal/symlink escapes (`PathEscapeError`), and non-local filesystems such as NFS/SMB (`FsUnsupportedError`) are refused before touching state.
- **No Silent Sandbox Claims**: Driver and MCP transports are not OS sandboxes. Unverified isolation dimensions remain `unknown` (or `mitigated`) and require explicit acceptance. Optional S4 dynamic proof strictly verifies four OS sandbox preconditions before execution (`SandboxUnavailableError` leaves `E2` intact).

## 3. CLI Surface (12 Converged Commands)

Entry point: `python3 -I skill/scripts/audit.py <subcommand> [--format json|human]` (JSON default; credentials must NEVER pass via `argv`; CLI tokens/keys rejected).

| Command | Summary |
|---|---|
| `guide` | Read-only security Q&A; asks one clarification question on ambiguous queries. |
| `doctor` | Non-destructive capability probe (`enforced` / `mitigated` / `unknown`); declares MCP non-sandbox. |
| `prepare` | Validates roots, freezes/mounts snapshot (`--snapshot-from`), plans S0 index & units, seeds 3 buckets, checks `G0`. Optional `--link-prior-run`, `--enable-s4`, repeatable `--framework-pack <dir>` (pack outside the target). |
| `run` | Acquires `long` lock (`--host claude\|codex`) for unattended full-scope dispatch, or activates `in_session` (`--host session`); `--concurrency auto` probes the ladder limit before dispatching, `--task-timeout` overrides the derived per-task budget. In `in_session`, **do not stop after one batch**: loop `next -> worker -> submit` until `stop_reason == "queue_drained"` (`remaining_pending == 0`, `in_flight == 0`). |
| `next` | Reclaims expired `in_session` leases automatically, claims per-bucket batch (`Verify > Hunt`), writes `0600 claim.json` + packet, and reports `stop_reason` / `remaining_pending` (`budget_exhausted` means run `resume --top-up`, not done). |
| `submit` | Single-transaction validation (`--attempt <id> <file\|->`, `--dry-run`), strictly requires `kind == task_kind`, accepts top-level `cards_cited` + `usage`, uses `sink` key for `sink_probe`, and ingests candidates from both `recon` and `hunt`. |
| `status` | Lock-free read-only projection of state, dual-denominator coverage, 3 buckets, and `unknown` capabilities; verify `pending == 0` before `finalize`. |
| `pause` | Zero-hold pause: deposits into `control/` inbox if a `long` lock is active; otherwise transitions to `paused` and reports in-flight leases (`--reclaim` immediately releases active `in_session` orphan claims). |
| `resume` | Verifies version, artifacts, and snapshot hash; `--salvage` replays events from `corrupt`; `--top-up <bucket>=<N>` expands budget; `--cede-verify <N>` cedes idle tail bucket-2 quota to bucket 3 (all inbox-capable, keep `paused`); `--patch-holes` reconciles the plan units' `context_supplied` union gaps and enqueues targeted `patch:` follow-up tasks — the ONLY legal consumption path for an `incomplete` run (`run` re-activates it; bare `resume` is refused). |
| `finalize` | Short-lock staged `G1/G2 -> B1/B2 -> G3/G4` atomic multi-generation publish (auto-populates `report/lessons.md` diagnostics and `report/SECURITY-ISSUES.md`); optional `--adjudicate <path>` for `E1 -> E2` external adjudication. |
| `report` | Lock-free read of latest complete generation; supports `--export sarif\|csv\|portable\|chains` and multi-partition consolidation `--merge-runs <dir2>... [--out-dir <dir>]` -> `FINAL-SECURITY-ISSUES.md` + `FINAL-LESSONS.md`. |
| `mcp` | Stdio JSON-RPC 2.0 server exposing `next`, `submit`, `status`, and strict `artifact_id`-only `read_artifact`. |

**Exit Codes**: `0` success, `1` internal / ledger or snapshot corruption, `2` usage / config / version mismatch (`VersionMismatchError`), `3` state / lock / conflict / budget exhausted, `4` schema / semantic / gate rejection (`validation.json` written, repairable up to 2 rounds), `5` environment / path / FS / probe / sandbox / host auth error, `130` interrupted (`SIGINT`).

## 4. Dossier Deliverables (`<run-dir>/`)

- `run.json`, `config.json`, `events.db`, `snapshot/manifest.json`, `plan/plan.json`, `inventory/summary.json`
- `tasks/<task_id>/{packet.json,result.json,validation.json,usage.json}`, `tasks/<task_id>/attempts/<attempt_id>/claim.json`
- `report/{REPORT.md,SECURITY-ISSUES.md,findings.json,NEEDS-VALIDATION.md,COVERAGE.md,coverage.csv,AUDIT-TRAIL.md,COST.md,lessons.md}`, `skill-review/{SKILL-REVIEW.md,portable.json}`
- `candidates/{final,chain-export}.json`, `findings/<id>/{record,history}.json` (`prove/<id>.json` when `--enable-s4` runs)

## 5. Dual Engines & Installation

- Requires Python 3.10+ (stdlib only). Verify readiness with `python3 -I skill/scripts/audit.py doctor [--probe]`.
- Both `--host claude` / `--host codex` drivers isolate task working directories, strip `x-*` schema keys, pipe prompts via stdin, classify auth/timeout/rate-limit deterministically, and transition `active -> paused` cleanly on circuit breaker trips.
- Version compatibility is checked on every run open (`2.1` schema / `2.x` skill & knowledge); mismatched runs fail fast with `VersionMismatchError` and are never silently migrated.
