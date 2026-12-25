#!/usr/bin/env python3
"""Cross-run fidelity disclosure report (L4 evidence support, SDR21-036/042).

Aggregates one or more completed run dossiers into a per-language x
per-parse-fidelity view of audit outcomes, so the design commitment
"publish real detection/verification shares per fidelity tier" can be
computed from real runs instead of being left unknown.

Per run it reads (dossier only -- never events.db, layer A/B1 files are
sufficient):
- ``run.json``                  run id, per-language parse fidelity matrix, denominators
- ``report/findings.json``      findings (verdict + languages list)
- ``report/lessons.md``         telemetry line (total_tokens) -- optional, null when absent

Output: JSON + Markdown tables, per run and aggregated per fidelity tier.

Honesty rules (same spirit as tools/evaluate_holdout.py):
- missing/unreadable inputs are reported as ``null`` with a reason, never
  filled with zeros;
- no ranking, no detection-rate claims, no coverage claims -- this tool
  reports what the runs recorded, nothing more;
- findings are attributed to every language listed on the finding, so
  cross-language findings count once per listed language (disclosed).

Usage:
    python3 tools/fidelity_report.py RUN_DIR [RUN_DIR ...] [--out DIR]
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: SYSTEM_DESIGN_V2_1.md §4.3 二/4 (分保真度真实指标披露)
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md (tools/ 交付侧工具)
# SWR21-024 / SDR21-036/042 支撑: L4 分保真度披露的跨 run 汇总入口
# 状态以统一测试结论为准；缺数据一律 null + 原因（设计原则 8）。
#

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPORT_SCHEMA_VERSION = "1.0"
VERDICTS = ("confirmed", "needs_validation", "rejected", "unverified")
TOKENS_RE = re.compile(r"total_tokens=(\d+)")


def _read_json(path: Path) -> tuple[Optional[Any], Optional[str]]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, f"missing file: {path.name}"
    except (OSError, ValueError) as exc:
        return None, f"unreadable {path.name}: {exc}"


def _tokens_from_lessons(run_dir: Path) -> tuple[Optional[int], Optional[str]]:
    lessons = run_dir / "report" / "lessons.md"
    try:
        text = lessons.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, "missing file: lessons.md"
    except OSError as exc:
        return None, f"unreadable lessons.md: {exc}"
    match = TOKENS_RE.search(text)
    if not match:
        return None, "no telemetry line found in lessons.md"
    return int(match.group(1)), None


def collect_run(run_dir: Path) -> Dict[str, Any]:
    """Read one dossier into the per-run fidelity view (missing -> null + reason)."""
    run_dir = Path(run_dir)
    entry: Dict[str, Any] = {"run_dir": str(run_dir)}

    run_json, err = _read_json(run_dir / "run.json")
    if run_json is None:
        entry["error"] = err
        entry["languages"] = {}
        entry["tokens_total"] = None
        entry["tokens_reason"] = "run.json unavailable"
        entry["findings_total"] = None
        return entry
    entry["run_id"] = run_json.get("run_id")
    entry["denominators"] = run_json.get("denominators")

    matrix = run_json.get("parse_fidelity_matrix") or {}
    if not isinstance(matrix, dict):
        matrix = {}

    findings, err = _read_json(run_dir / "report" / "findings.json")
    findings_list: List[Dict[str, Any]] = []
    findings_err: Optional[str] = None
    if isinstance(findings, list):
        findings_list = [f for f in findings if isinstance(f, dict)]
    elif isinstance(findings, dict):
        maybe = findings.get("findings")
        findings_list = [f for f in maybe if isinstance(f, dict)] if isinstance(maybe, list) else []
        if not isinstance(maybe, list):
            findings_err = "findings.json has no findings list"
    else:
        findings_err = err

    entry["findings_total"] = len(findings_list) if findings_err is None else None
    entry["findings_reason"] = findings_err

    tokens, tokens_err = _tokens_from_lessons(run_dir)
    entry["tokens_total"] = tokens
    entry["tokens_reason"] = tokens_err

    per_language: Dict[str, Dict[str, Any]] = {}
    languages = sorted(set(matrix.keys()) | {
        lang for f in findings_list for lang in (f.get("languages") or []) if isinstance(lang, str)
    })
    for lang in languages:
        fidelity = None
        node = matrix.get(lang)
        if isinstance(node, dict):
            fidelity = node.get("fidelity")
        counts = {v: 0 for v in VERDICTS}
        for f in findings_list:
            if lang in (f.get("languages") or []):
                verdict = f.get("verdict")
                if verdict in counts:
                    counts[verdict] += 1
        total_findings_for_lang = sum(counts.values())
        needs_share = None
        if total_findings_for_lang > 0:
            needs_share = round(counts["needs_validation"] / total_findings_for_lang, 4)
        per_language[lang] = {
            "fidelity": fidelity if fidelity else None,
            "fidelity_reason": None if fidelity else "no parse_fidelity_matrix entry",
            "findings": counts,
            "needs_validation_share": needs_share,
        }
    entry["languages"] = per_language
    return entry


def aggregate(runs: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Roll the per-run views up into per-fidelity-tier totals.

    Findings from all runs are summed per language fidelity; runs whose
    fidelity is unknown contribute to the ``unknown`` tier (disclosed).
    """
    tiers: Dict[str, Dict[str, Any]] = {}
    for entry in runs:
        run_key = entry.get("run_id") or entry["run_dir"]
        for lang, view in (entry.get("languages") or {}).items():
            tier = view.get("fidelity") or "unknown"
            bucket = tiers.setdefault(
                tier,
                {
                    "languages": set(),
                    "runs": set(),
                    "findings": {v: 0 for v in VERDICTS},
                    "tokens_by_run": {},
                },
            )
            bucket["languages"].add(lang)
            bucket["runs"].add(run_key)
            for v in VERDICTS:
                bucket["findings"][v] += view["findings"][v]
            if entry.get("tokens_total") is not None and run_key not in bucket["tokens_by_run"]:
                bucket["tokens_by_run"][run_key] = int(entry["tokens_total"])
    out: Dict[str, Dict[str, Any]] = {}
    for tier, bucket in tiers.items():
        total = sum(bucket["findings"].values())
        tok_vals = list(bucket["tokens_by_run"].values())
        out[tier] = {
            "languages": sorted(bucket["languages"]),
            "runs": len(bucket["runs"]),
            "findings": bucket["findings"],
            "findings_total": total,
            "needs_validation_share": round(bucket["findings"]["needs_validation"] / total, 4)
            if total > 0
            else None,
            "tokens_total": sum(tok_vals) if tok_vals else None,
        }
    return out


DISCLAIMER = (
    "Cross-run fidelity disclosure: reports what the referenced run dossiers "
    "recorded. No ranking, no detection-rate or coverage claim; null means the "
    "underlying dossier did not provide the value. Findings are attributed to "
    "every language listed on the finding."
)


def render_markdown(per_run: List[Dict[str, Any]], agg: Dict[str, Dict[str, Any]]) -> str:
    lines = ["# Cross-Run Fidelity Report", "", f"> {DISCLAIMER}", ""]
    for entry in per_run:
        rid = entry.get("run_id") or entry.get("run_dir")
        lines.append(f"## Run `{rid}`")
        lines.append("")
        if entry.get("error"):
            lines.append(f"- run.json error: {entry['error']}")
        lines.append(
            f"- findings total: {entry['findings_total']}"
            + (f" ({entry['findings_reason']})" if entry.get("findings_reason") and entry["findings_total"] is None else "")
        )
        tokens = entry.get("tokens_total")
        lines.append(
            f"- tokens total: {tokens if tokens is not None else 'null'}"
            + (f" ({entry['tokens_reason']})" if tokens is None and entry.get("tokens_reason") else "")
        )
        lines.append("")
        lines.append("| language | fidelity | confirmed | needs_validation | rejected | unverified | nv share |")
        lines.append("|---|---|---|---|---|---|---|")
        for lang, view in sorted((entry.get("languages") or {}).items()):
            c = view["findings"]
            fidelity = view.get("fidelity")
            fidelity_cell = fidelity if fidelity else f"null ({view.get('fidelity_reason')})"
            nv = view.get("needs_validation_share")
            lines.append(
                f"| `{lang}` | {fidelity_cell} | {c['confirmed']} | {c['needs_validation']} "
                f"| {c['rejected']} | {c['unverified']} | {nv if nv is not None else 'null'} |"
            )
        lines.append("")
    lines.append("## Aggregate by fidelity tier")
    lines.append("")
    lines.append("| tier | languages | runs | confirmed | needs_validation | rejected | unverified | nv share | tokens |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for tier in sorted(agg):
        a = agg[tier]
        nv = a.get("needs_validation_share")
        lines.append(
            f"| `{tier}` | {', '.join(a['languages'])} | {a['runs']} | {a['findings']['confirmed']} "
            f"| {a['findings']['needs_validation']} | {a['findings']['rejected']} | {a['findings']['unverified']} "
            f"| {nv if nv is not None else 'null'} | {a['tokens_total'] if a['tokens_total'] is not None else 'null'} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-run fidelity disclosure report (L4 support)")
    parser.add_argument("run_dirs", nargs="+", help="completed run directories")
    parser.add_argument("--out", default=None, help="output directory (default: print JSON to stdout)")
    args = parser.parse_args(argv)

    per_run = [collect_run(Path(d)) for d in args.run_dirs]
    agg = aggregate(per_run)
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "disclaimer": DISCLAIMER,
        "runs": per_run,
        "aggregate_by_fidelity": agg,
    }
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "fidelity_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (out_dir / "fidelity_report.md").write_text(render_markdown(per_run, agg), encoding="utf-8")
        print(f"Reports: {out_dir / 'fidelity_report.json'}")
        print(f"         {out_dir / 'fidelity_report.md'}")
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
