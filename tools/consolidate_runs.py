#!/usr/bin/env python3
"""Consolidate multi-partition `<run-dir>` dossiers into ONE FINAL-SECURITY-ISSUES.md and ONE FINAL-LESSONS.md."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skill" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from auditkit.reporting.consolidate import consolidate_runs  # noqa: E402


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Consolidate multiple polyglot-audit run directories into FINAL-SECURITY-ISSUES.md and FINAL-LESSONS.md."
    )
    parser.add_argument("--runs-root", help="Directory containing multiple partition <run-dir> subdirectories")
    parser.add_argument("--run-dir", action="append", default=[], help="Explicit <run-dir> path (repeatable)")
    parser.add_argument("--out-dir", required=True, help="Directory where consolidated markdown files will be written")
    parser.add_argument("--include-rejected", action="store_true", default=False)
    args = parser.parse_args(argv)

    dirs: List[Path] = [Path(p) for p in args.run_dir]
    if args.runs_root:
        root = Path(args.runs_root)
        for child in sorted(root.iterdir()):
            if child.is_dir() and ((child / "report" / "findings.json").is_file() or (child / "run.json").is_file()):
                dirs.append(child)
    if not dirs:
        parser.error("Provide at least one --run-dir or a --runs-root containing run directories.")

    res = consolidate_runs(dirs, output_dir=args.out_dir, include_rejected=args.include_rejected)
    summary = {k: v for k, v in res.items() if k not in ("consolidated_security_md", "consolidated_lessons_md")}
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
