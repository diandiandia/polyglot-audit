"""Cross-run consolidation of security findings and skill lessons (`SDR21-034`, `SDR21-036`).

Reads multiple finalized (or halted) `<run-dir>/` dossiers using only stdlib +
layer-safe dossier artifacts (`run.json`, `report/findings.json`,
`skill-review/portable.json`, `report/lessons.md`), altering no source skill
payload. The ONE ledger read per partition is its committed
``report_generation_id`` (`A2`): generation directories exist before the
commit, so the pin must come from the ledger, not from directory names
(2026-12-12 review P0). Produces:
1. A deduplicated executive security report (`FINAL-SECURITY-ISSUES.md`).
2. A deduplicated skill-lessons & anomaly summary (`FINAL-LESSONS.md`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from auditkit.contracts.errors import InvalidInputError
from auditkit.ledger.db import get_readonly_connection
from auditkit.reporting.secret_masker import mask_secrets

_VERDICT_STRENGTH = {"confirmed": 3, "needs_validation": 2, "unverified": 1, "rejected": 0}
_URGENCY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_PRIO_RANK = {"V1": 0, "V2": 1, "V3": 2}


def partition_and_sort_findings(
    findings: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Partition non-rejected findings into (confirmed, needs_validation, unverified) sorted by urgency/priority."""
    confirmed = [f for f in findings if f.get("verdict") == "confirmed"]
    needs_val = [f for f in findings if f.get("verdict") == "needs_validation"]
    unverified = [f for f in findings if f.get("verdict") == "unverified"]
    confirmed.sort(
        key=lambda f: (
            _URGENCY_RANK.get(str((f.get("rating") or {}).get("final_urgency") or "P3"), 9),
            str(f.get("finding_id") or ""),
        )
    )
    needs_val.sort(
        key=lambda f: (
            _PRIO_RANK.get(str((f.get("rating") or {}).get("validation_priority") or "V2"), 9),
            str(f.get("finding_id") or ""),
        )
    )
    return confirmed, needs_val, unverified


def render_security_issues_sections(
    confirmed: List[Dict[str, Any]],
    needs_val: List[Dict[str, Any]],
    unverified: List[Dict[str, Any]],
    *,
    is_zh: bool = True,
    show_partition_col: bool = False,
    unverified_candidates: Optional[List[Dict[str, Any]]] = None,
) -> List[str]:
    """Render shared index table + confirmed/needs_validation/unverified sections for Security Issues reports."""
    lines: List[str] = [
        f"## {'一、问题索引总表' if is_zh else '1. Executive Index'}",
        "",
    ]
    ordered_all = confirmed + needs_val + unverified
    if not ordered_all:
        lines.append(
            "未检出已确认或待核验安全问题。" if is_zh else "No confirmed, needs_validation, or unverified security issues."
        )
    else:
        if show_partition_col:
            lines.append("| ID | 来源分区 | 裁决 | 紧迫度/优先级 | 严重度 | 证据 | 标题 / 问题类 | 位置 (Sink) |")
            lines.append("|---|---|---|---|---|---|---|---|")
        else:
            lines.append(
                "| ID | 裁决 | 紧迫度/优先级 | 严重度 | 证据 | 问题类 / 标题 | 位置 (Sink) |"
                if is_zh
                else "| ID | Verdict | Urgency/Priority | Severity | Evidence | Issue / Title | Location (Sink) |"
            )
            lines.append("|---|---|---|---|---|---|---|")
        for f in ordered_all:
            fid = str(f.get("finding_id") or "")
            verdict = str(f.get("verdict") or "")
            r = f.get("rating") if isinstance(f.get("rating"), dict) else {}
            prio = str(r.get("final_urgency") or r.get("validation_priority") or "-")
            sev = str(r.get("final_severity") or r.get("calculated_severity") or "-")
            ev = str(f.get("evidence_level") or "E1")
            issue_title = str(f.get("title") or f.get("issue_id") or f.get("issue") or "").replace("|", "/")
            snk = f.get("sink") if isinstance(f.get("sink"), dict) else {}
            loc = f"{snk.get('path', '?')}:{snk.get('line', '?')}" if snk.get("path") else "?"
            if show_partition_col:
                parts = ", ".join(f.get("_source_partitions") or [])
                lines.append(f"| `{fid}` | `{parts}` | `{verdict}` | **{prio}** | {sev} | `{ev}` | {issue_title} | `{loc}` |")
            else:
                lines.append(f"| `{fid}` | `{verdict}` | **{prio}** | {sev} | `{ev}` | {issue_title} | `{loc}` |")

    sec2_title = "二、已确认安全漏洞详情（建议优先修复）" if is_zh else "2. Confirmed Vulnerabilities"
    lines.extend(["", f"## {sec2_title}", ""])
    if not confirmed:
        lines.append("无已确认漏洞。" if is_zh else "None.")
    for f in confirmed:
        r = f.get("rating") if isinstance(f.get("rating"), dict) else {}
        src = f.get("source") if isinstance(f.get("source"), dict) else {}
        snk = f.get("sink") if isinstance(f.get("sink"), dict) else {}
        rem = f.get("remediation") if isinstance(f.get("remediation"), dict) else {}
        rem_text = rem.get("change") or rem.get("summary") or "N/A"
        lines.append(
            f"### {f.get('finding_id')} [{r.get('final_urgency', 'P3')} / {r.get('final_severity', '-')}] "
            f"{f.get('title') or f.get('issue_id') or ''}"
        )
        if show_partition_col:
            parts = ", ".join(f.get("_source_partitions") or [])
            lines.append(f"- **来源分区**: {parts} | **证据等级**: `{f.get('evidence_level', 'E2')}`")
            lines.append(
                f"- **Source → Sink**: `{src.get('path', '?')}:{src.get('line', '?')}` -> "
                f"`{snk.get('path', '?')}:{snk.get('line', '?')}`"
            )
            steps = [st for st in (f.get("steps") or []) if isinstance(st, dict)]
            if steps:
                lines.append("- **调用链要点**:")
                for idx, st in enumerate(steps, 1):
                    lines.append(f"  {idx}. `{st.get('path', '?')}:{st.get('line', '?')}` [{st.get('role', 'hop')}] {st.get('note', '')}")
        else:
            lines.append(
                f"- **{'位置' if is_zh else 'Location'}**: `{src.get('path', '?')}:{src.get('line', '?')}` -> "
                f"`{snk.get('path', '?')}:{snk.get('line', '?')}`"
            )
        lines.extend([f"- **{'修复建议' if is_zh else 'Remediation'}**: {rem_text}", ""])

    sec3_title = "三、待核验安全隐患（附阻塞原因与下一步）" if is_zh else "3. Needs-Validation Leads"
    lines.extend(["", f"## {sec3_title}", ""])
    if not needs_val:
        lines.append("无待核验项。" if is_zh else "None.")
    for f in needs_val:
        r = f.get("rating") if isinstance(f.get("rating"), dict) else {}
        snk = f.get("sink") if isinstance(f.get("sink"), dict) else {}
        blockers = ", ".join(str(b) for b in (f.get("blockers") or [])) or "unknown"
        lines.append(
            f"### {f.get('finding_id')} [{r.get('validation_priority', 'V2')}] {f.get('title') or f.get('issue_id') or ''}"
        )
        loc_part = f"**{'位置' if is_zh else 'Location'}**: `{snk.get('path', '?')}:{snk.get('line', '?')}`"
        if show_partition_col:
            loc_part = f"**来源分区**: {', '.join(f.get('_source_partitions') or [])} | {loc_part}"
        lines.extend([
            f"- {loc_part} | **blockers**: `{blockers}`",
            f"- **{'核验计划' if is_zh else 'Validation Plan'}**: {f.get('validation_plan') or 'N/A'}",
            "",
        ])

    cand_fallback = [c for c in (unverified_candidates or []) if isinstance(c, dict)] if not unverified else []
    if unverified or cand_fallback:
        lines.extend(["", f"## {'四、中止时尚未验证候选' if is_zh else '4. Unverified Candidates On Halt'}", ""])
        for f in unverified:
            snk = f.get("sink") if isinstance(f.get("sink"), dict) else {}
            parts_prefix = f"{', '.join(f.get('_source_partitions') or [])}, " if show_partition_col else ""
            lines.append(
                f"- `{f.get('finding_id')}` ({parts_prefix}`{snk.get('path', '?')}:{snk.get('line', '?')}`): "
                f"{f.get('unverified_reason') or 'queued'}"
            )
        for c in cand_fallback:
            snk = c.get("sink") if isinstance(c.get("sink"), dict) else {}
            cid = c.get("candidate_id") or c.get("finding_id") or "candidate"
            lines.append(
                f"- `{cid}` (`{snk.get('path', '?')}:{snk.get('line', '?')}`): "
                f"{c.get('issue_id') or c.get('issue') or 'queued'}"
            )
        lines.append("")
    return lines


def _format_token_metric(raw_tok: Any) -> str:
    if isinstance(raw_tok, dict):
        val = raw_tok.get("value")
        reason = raw_tok.get("reason")
        if val is not None:
            return str(val)
        return f"null ({reason})" if reason else "null"
    return str(raw_tok) if raw_tok is not None else "null"


def _safe_load_json(path: Path) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return None


def _committed_generation(rdir: Path) -> Optional[int]:
    """The partition's COMMITTED report generation, read once from its ledger.

    A2 protocol: finalize stages bytes into ``report/generations/<gen>/``
    BEFORE the single-transaction commit, so directory names are not commit
    evidence -- ``runs.report_generation_id`` is (2026-12-12 review P0: the
    previous highest-directory-number guess read a staged, uncommitted
    generation and merged its payload as if published). Read-only snapshot
    of the partition ledger; ``None`` when the ledger is absent/unreadable
    or the run has no committed generation (pre-A2 partitions keep the
    legacy fixed-path layout and need no generation pin).
    """
    db = rdir / "events.db"
    if not db.is_file():
        return None
    try:
        # Connection ownership stays in the ledger package (包间 DAG: only
        # ledger opens SQLite); this is the merge's single ledger read.
        conn = get_readonly_connection(db)
        try:
            row = conn.execute(
                "SELECT MAX(report_generation_id) FROM runs"
            ).fetchone()
        finally:
            conn.close()
    except Exception as exc:
        raise InvalidInputError(
            f"consolidate --merge-runs cannot read committed generation from {db}: {exc}",
            details={"run_dir": str(rdir), "db": str(db)},
        ) from exc
    if row is None or row[0] is None:
        return None
    try:
        gen = int(row[0])
    except (TypeError, ValueError):
        return None
    return gen or None


def _partition_payload_base(rdir: Path, generation: Optional[int]) -> Path:
    """ONE decision per partition: where its committed payloads live (`A2`-aware).

    ``generation`` is the partition's committed ``runs.report_generation_id``
    (see ``_committed_generation``). When the matching generation directory
    exists, EVERY dossier read of this partition is pinned to it: a
    concurrently staged-but-uncommitted generation can never leak into a
    merged report, and reads can never mix generations (findings from gen-2,
    portable from gen-1). A committed generation whose directory lacks a
    payload surfaces as missing -- never silently substituted by an older
    copy. Partitions whose committed generation predates the generation-dir
    layout (pre-`A2` dossiers: ``runs.report_generation_id`` set, no
    ``report/generations/`` dir) keep the legacy fixed paths, which hold
    exactly that generation's committed bytes."""
    if generation is not None:
        gen_dir = rdir / "report" / "generations" / f"gen-{generation:08d}"
        if gen_dir.is_dir():
            return gen_dir
    return rdir


def _resolve_partition_file(base: Path, rel: str) -> Path:
    """Resolve one payload under the partition's committed payload base."""
    return base / rel


def _finding_dedup_key(f: Dict[str, Any]) -> str:
    fp = f.get("fingerprint")
    if isinstance(fp, dict) and fp.get("digest"):
        src = f.get("source") if isinstance(f.get("source"), dict) else {}
        return f"fp:{fp['digest']}|{src.get('path', '')}"
    snk = f.get("sink") if isinstance(f.get("sink"), dict) else {}
    src = f.get("source") if isinstance(f.get("source"), dict) else {}
    issue = f.get("issue_id") or f.get("issue") or f.get("title") or f.get("finding_id") or ""
    return f"fallback:{issue}|{snk.get('path', '')}|{snk.get('symbol', '')}|{src.get('path', '')}"


def _extract_lesson_bullets(lessons_path: Path) -> Tuple[List[str], List[Tuple[str, str, str, str]]]:
    """Extract auto-review lines and open/confirmed diagnostic rows from a run's `lessons.md`."""
    anomalies: List[str] = []
    rows: List[Tuple[str, str, str, str]] = []
    if not lessons_path.is_file():
        return anomalies, rows
    text = lessons_path.read_text(encoding="utf-8", errors="replace")
    sec2 = ""
    if "## 二、" in text:
        sec2 = text.split("## 二、", 1)[1].split("## 三、", 1)[0]
    for line in sec2.splitlines():
        s = line.strip()
        if s.startswith("- "):
            item = s[2:].strip()
            # Skip empty template-glitch bullets such as "**[medium] cost**:" with no body.
            if re.match(r"^\*\*\[[^\]]+\]\s+[^*]+\*\*:\s*$", item):
                continue
            anomalies.append(item)
    for sec_marker in ("## 三、", "## 四、"):
        if sec_marker not in text:
            continue
        sec_body = text.split(sec_marker, 1)[1].split("\n## ", 1)[0]
        for line in sec_body.splitlines():
            s = line.strip()
            if not s.startswith("|"):
                continue
            cells = [c.strip() for c in s.strip("|").split("|")]
            tag = cells[0].strip("` ") if cells else ""
            if len(cells) < 4 or not re.match(r"^(?:[LO]-\d+|AUTO-\d+)$", tag):
                continue
            if tag.startswith("L-") and len(cells) >= 5:
                # L-xx table: | # | 轮次 | 现象 | 根因 | 修复 | 回归测试 | 状态 |
                rows.append((tag, cells[2], cells[3], cells[4]))
            else:
                # O-xx / AUTO-xx table: | # | 证据 | 影响 | 建议修复方向 | 状态 |
                rows.append((tag, cells[1], cells[2], cells[3]))
    return anomalies, rows


def _validate_output_dir(output_dir: Path, run_dirs: Sequence[Path]) -> None:
    """Refuse `--out-dir` inside any involved run's frozen `snapshot/` or audited `target`.

    `report` is read-only over the dossier; the only writes it may ever perform
    are the explicit `--out-dir` FINAL-* files, and those must never land inside
    an immutable snapshot or the target repository being audited (2026-12-05 P3).
    """
    try:
        out_res = output_dir.resolve()
    except OSError as exc:
        raise InvalidInputError(
            f"--out-dir cannot be resolved: {output_dir} ({exc})",
            details={"out_dir": str(output_dir)},
        ) from exc
    for rdir in run_dirs:
        protected: List[Tuple[str, Path]] = [("snapshot", rdir / "snapshot")]
        # Use canonical config.json only (run.json carries no target field).
        meta = _safe_load_json(rdir / "config.json") or {}
        target = meta.get("target") if isinstance(meta, dict) else None
        if isinstance(target, str) and target.strip():
            protected.append(("target", Path(target)))
        for label, base in protected:
            try:
                base_res = base.resolve()
            except OSError:
                continue
            if out_res == base_res or base_res in out_res.parents:
                raise InvalidInputError(
                    f"--out-dir must not be inside the {label} directory of run "
                    f"`{rdir.name or rdir}`: {output_dir}",
                    details={"out_dir": str(output_dir), "protected": str(base_res), "kind": label},
                )


def consolidate_runs(
    run_dirs: Sequence[str | Path],
    *,
    output_dir: Optional[str | Path] = None,
    include_rejected: bool = False,
) -> Dict[str, Any]:
    """Consolidate multiple `<run-dir>` dossiers into unified security and lessons reports."""
    paths = [Path(p) for p in run_dirs if p]

    # A3: validate every partition's REQUIRED inputs before merging. A
    # missing directory, unreadable run.json, or corrupt findings.json must
    # refuse the merge outright -- "could not read data" is never reported as
    # "checked, found zero". The committed generation is resolved ONCE per
    # partition here and every later read is pinned to it (A2 P0 fix).
    # Optional layer-safe inputs (portable.json, lessons.md) stay tolerant:
    # older partitions legitimately lack them.
    invalid_partitions: List[Dict[str, Any]] = []
    partition_base: Dict[str, Path] = {}
    for rdir in paths:
        rkey = str(rdir.resolve())
        label = rdir.name or str(rdir)
        problems: List[str] = []
        if _safe_load_json(rdir / "run.json") is None:
            problems.append("run.json missing/unreadable")
        gen = _committed_generation(rdir)
        base = _partition_payload_base(rdir, gen)
        partition_base[rkey] = base
        findings_probe = _safe_load_json(_resolve_partition_file(base, "report/findings.json"))
        if findings_probe is None:
            problems.append("report/findings.json missing/unreadable")
        elif isinstance(findings_probe, list):
            # 2026-12-12 review: element structure is part of validity --
            # ``{}``, ``{"findings": null}`` or ``[null]`` must refuse the
            # merge, not silently count as a zero-finding partition. A legal
            # empty array (``[]``) stays a valid zero.
            bad = sum(1 for f in findings_probe if not isinstance(f, dict))
            if bad:
                problems.append(f"report/findings.json has {bad} non-object finding element(s)")
        elif isinstance(findings_probe, dict):
            flist = findings_probe.get("findings")
            if not isinstance(flist, list):
                problems.append('report/findings.json is an object without a "findings" list')
            else:
                bad = sum(1 for f in flist if not isinstance(f, dict))
                if bad:
                    problems.append(f"report/findings.json findings has {bad} non-object element(s)")
        else:
            problems.append("report/findings.json is not a JSON list/object")
        if problems:
            invalid_partitions.append({"partition": label, "problems": problems})
    if invalid_partitions:
        raise InvalidInputError(
            "consolidate --merge-runs refuses to merge: "
            + json.dumps(invalid_partitions, ensure_ascii=False)
            + " (a partition that cannot be read must not count as a zero-finding partition)"
        )

    run_summaries: List[Dict[str, Any]] = []
    merged_findings: Dict[str, Dict[str, Any]] = {}
    lesson_anomalies: Dict[str, set[str]] = {}
    diagnostic_rows: List[Dict[str, str]] = []
    seen_diag_keys: set[Tuple[str, str]] = set()
    zero_cited_runs: List[str] = []
    partition_languages: List[str] = []

    for rdir in paths:
        rkey = str(rdir.resolve())
        label = rdir.name or str(rdir)
        run_meta = _safe_load_json(rdir / "run.json")
        run_id = str((run_meta or {}).get("run_id") or label)
        base = partition_base.get(rkey, rdir)
        portable = _safe_load_json(_resolve_partition_file(base, "skill-review/portable.json"))
        sk_metrics = (portable or {}).get("metrics") if isinstance(portable, dict) else {}
        cov = (portable or {}).get("coverage") if isinstance(portable, dict) else {}
        if isinstance(cov, dict) and cov.get("cards_cited_distinct") == 0:
            zero_cited_runs.append(label)

        cfg_doc = _safe_load_json(rdir / "config.json")
        part_lang = str((cfg_doc or {}).get("report_language") or "") if isinstance(cfg_doc, dict) else ""
        if part_lang:
            partition_languages.append(part_lang)
        raw_findings = _safe_load_json(_resolve_partition_file(base, "report/findings.json"))
        flist: List[Dict[str, Any]] = []
        if isinstance(raw_findings, list):
            flist = [f for f in raw_findings if isinstance(f, dict)]
        elif isinstance(raw_findings, dict) and isinstance(raw_findings.get("findings"), list):
            flist = [f for f in raw_findings["findings"] if isinstance(f, dict)]

        c_cnt = sum(1 for f in flist if f.get("verdict") == "confirmed")
        nv_cnt = sum(1 for f in flist if f.get("verdict") == "needs_validation")
        uv_cnt = sum(1 for f in flist if f.get("verdict") == "unverified")
        run_summaries.append({
            "partition": label,
            "run_id": run_id,
            "snapshot_id": str((run_meta or {}).get("snapshot_id") or "-"),
            "generation": None if base == rdir else base.name,
            "confirmed": c_cnt,
            "needs_validation": nv_cnt,
            "unverified": uv_cnt,
            "context_coverage_ratio": (cov or {}).get("context_coverage_ratio"),
            "token_total": (sk_metrics or {}).get("token_total"),
            "report_language": part_lang or None,
        })

        for f in flist:
            verdict = str(f.get("verdict") or "unverified")
            if verdict == "rejected" and not include_rejected:
                continue
            key = _finding_dedup_key(f)
            existing = merged_findings.get(key)
            if existing is None:
                copy_f = json.loads(json.dumps(f))
                copy_f["_source_partitions"] = [label]
                merged_findings[key] = copy_f
            else:
                if label not in existing["_source_partitions"]:
                    existing["_source_partitions"].append(label)
                if _VERDICT_STRENGTH.get(verdict, 0) > _VERDICT_STRENGTH.get(str(existing.get("verdict")), 0):
                    parts = existing["_source_partitions"]
                    merged_findings[key] = json.loads(json.dumps(f))
                    merged_findings[key]["_source_partitions"] = parts

        anoms, d_rows = _extract_lesson_bullets(_resolve_partition_file(base, "report/lessons.md"))
        for a in anoms:
            lesson_anomalies.setdefault(a, set()).add(label)
        for tag, col2, col3, col4 in d_rows:
            dk = (col2, col3)
            if dk not in seen_diag_keys:
                seen_diag_keys.add(dk)
                diagnostic_rows.append({
                    "partition": label,
                    "id": tag,
                    "summary": col2,
                    "detail": col3,
                    "fix": col4,
                })

    all_findings = list(merged_findings.values())
    confirmed, needs_val, unverified = partition_and_sort_findings(all_findings)

    # Mixed-language selection rule (2026-12-12 review B3): the merged report
    # is Chinese only when EVERY language-declaring partition is zh; any en
    # partition (or unknown) renders the neutral English template. The title
    # line stays bilingual so either audience can identify the document.
    is_zh = bool(partition_languages) and all(lang == "zh" for lang in partition_languages)

    # --- Build FINAL-SECURITY-ISSUES.md ---
    sec_lines: List[str] = [
        "# 最终信息安全问题汇总报告 (Consolidated Security Issues)",
        "",
        f"- **汇总分区 / Run 数**: {len(run_summaries)} | **去重后总计**: {len(all_findings)} "
        f"(**confirmed**: {len(confirmed)} | **needs_validation**: {len(needs_val)} | **unverified**: {len(unverified)})",
        "",
    ]
    sec_lines.extend(
        render_security_issues_sections(
            confirmed,
            needs_val,
            unverified,
            is_zh=is_zh,
            show_partition_col=True,
        )
    )

    # --- Build FINAL-LESSONS.md ---
    les_lines: List[str] = [
        "# 最终 Skill 问题与自审汇总 (Consolidated Skill Lessons)",
        "",
        f"> 共聚合 **{len(run_summaries)}** 个运行卷宗的自审与运行期诊断记录（按层 B1 脱敏口径生成，不修改源 Skill 载荷）。",
        "",
        "## 一、各分区运行概览",
        "",
        "| 分区目录 | Run ID | confirmed | needs_validation | unverified | 上下文覆盖率 | Token 总量 |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for rs in run_summaries:
        cov_val = rs["context_coverage_ratio"]
        cov_str = f"{cov_val:.4f}" if isinstance(cov_val, (int, float)) else "unknown"
        tok_str = _format_token_metric(rs["token_total"])
        les_lines.append(
            f"| `{rs['partition']}` | `{rs['run_id']}` | {rs['confirmed']} | {rs['needs_validation']} | {rs['unverified']} | {cov_str} | {tok_str} |"
        )

    les_lines.extend(["", "## 二、跨分区汇总的 SKILL-REVIEW 异常", ""])
    if not lesson_anomalies and not zero_cited_runs:
        les_lines.append("各分区未检出异常告警。")
    else:
        for text, parts in sorted(lesson_anomalies.items()):
            les_lines.append(f"- {text} （涉及分区: {', '.join(sorted(parts))}）")
        if zero_cited_runs:
            les_lines.append(f"- **[knowledge] card_coverage**: 共 {len(zero_cited_runs)} 个分区知识卡引用数为 0（{', '.join(sorted(zero_cited_runs))}）")

    les_lines.extend(["", "## 三、汇总的运行缺陷与开放诊断条目", ""])
    if not diagnostic_rows:
        les_lines.append("未收集到 `L-xx`/`O-xx`/`AUTO-xx` 结构化诊断行。")
    else:
        les_lines.append("| 编号 | 首次出现分区 | 现象 / 证据 | 根因 / 影响 | 修复方向 |")
        les_lines.append("|---|---|---|---|---|")
        for row in diagnostic_rows:
            les_lines.append(
                f"| `{row['id']}` | `{row['partition']}` | {row['summary']} | {row['detail']} | {row['fix']} |"
            )
    les_lines.append("")

    sec_md = mask_secrets("\n".join(sec_lines))
    les_md = mask_secrets("\n".join(les_lines))

    written_files: Dict[str, str] = {}
    if output_dir is not None:
        out_p = Path(output_dir)
        _validate_output_dir(out_p, paths)
        out_p.mkdir(parents=True, exist_ok=True)
        sec_path = out_p / "FINAL-SECURITY-ISSUES.md"
        les_path = out_p / "FINAL-LESSONS.md"
        sec_path.write_text(sec_md, encoding="utf-8")
        les_path.write_text(les_md, encoding="utf-8")
        written_files = {
            "final_security_issues_md": str(sec_path),
            "final_lessons_md": str(les_path),
        }

    return {
        "schema_version": "2.1",
        "runs_consolidated": len(run_summaries),
        "total_findings_dedup": len(all_findings),
        "counts": {
            "confirmed": len(confirmed),
            "needs_validation": len(needs_val),
            "unverified": len(unverified),
        },
        "consolidated_security_md": sec_md,
        "consolidated_lessons_md": les_md,
        "written_files": written_files,
    }
