#!/usr/bin/env python3
"""Leak-zero automation for the pollution-prevention loop (SDR21-034 / STR21-046).

The design loop is: a real-run defect is archived locally in `report/lessons.md`
(layer B1, target-derived wording allowed there) -> the fix/knowledge is
abstracted into generic mechanisms with purely synthetic fixtures -> the
public payload must contain ZERO target-derived identifiers.

This tool closes the loop mechanically: given a terms file (JSON array of
target-derived identifiers, e.g. extracted from lessons.md), it scans the
skill payload and test fixtures for ANY occurrence and exits non-zero on the
first hit. Run it before merging any fix or knowledge card that originated
from a real audit run.

Usage:
    python3 tools/check_payload_leak_zero.py --terms-file terms.json \
        --paths skill tests/fixtures

Exit codes: 0 = zero hits; 1 = leaks found; 2 = usage error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKIP_SUFFIXES = {".pyc", ".png", ".jpg", ".gif", ".ico", ".zip", ".gz", ".db"}
SKIP_DIRS = {"__pycache__", ".git", ".pytest_cache", "node_modules"}


def load_terms(terms_file: Path) -> list:
    data = json.loads(terms_file.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("terms") or []
    terms = [str(t).strip() for t in data if str(t).strip()]
    if not terms:
        raise SystemExit("terms file contains no usable terms")
    return terms


def scan(paths: list, terms: list, exclude_file: Path | None = None) -> list:
    """Return [(path, lineno, term)] for every leak hit.

    ``exclude_file`` (resolved during comparison) skips one file — used for
    the terms list itself, the only file that legitimately contains the
    target tokens (2026-12-15 review: scanning the repo root used to flag
    the checker's own blacklist).
    """
    hits: list = []
    lowered = [(t, t.lower()) for t in terms]
    for root in paths:
        root = Path(root)
        if root.is_file():
            candidates = [root]
        else:
            candidates = sorted(
                p for p in root.rglob("*")
                if p.is_file()
                and not (set(p.parts) & SKIP_DIRS)
                and p.suffix.lower() not in SKIP_SUFFIXES
            )
        for p in candidates:
            if exclude_file is not None and p.resolve() == exclude_file.resolve():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                for term, term_lower in lowered:
                    if term_lower in line.lower():
                        hits.append((str(p), lineno, term))
    return hits


def terms_from_lessons(lessons_path: Path) -> list:
    """Derive candidate target-private terms from a run's ``report/lessons.md``.

    Closes the SDR21-034 loop: lessons record target-derived nouns in Markdown
    code spans; those spans become the scan terms for the payload zero-leak
    check. High-frequency generic short tokens are filtered.
    """
    text = lessons_path.read_text(encoding="utf-8", errors="replace")
    terms: list = []
    for span in re.findall(r"`([^`\n]+)`", text):
        tok = span.strip()
        if len(tok) >= 5 and re.fullmatch(r"[A-Za-z0-9_.:/\\-]+", tok) and ("_" in tok or "." in tok or "/" in tok):
            terms.append(tok)
    return sorted(set(terms))


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-leak scan of the public payload")
    parser.add_argument("--terms-file", required=True, help="JSON file with target-derived terms")
    parser.add_argument(
        "--terms-from-lessons", type=Path, default=None,
        help="derive extra scan terms from a run's report/lessons.md (SDR21-034 closed loop)",
    )
    parser.add_argument(
        "--paths", nargs="+", default=["skill", "tests/fixtures"],
        help="payload roots to scan (default: skill tests/fixtures)",
    )
    args = parser.parse_args(argv)

    terms_file = Path(args.terms_file)
    if not terms_file.is_file():
        print(f"terms file not found: {terms_file}", file=sys.stderr)
        return 2
    terms = load_terms(terms_file)
    if args.terms_from_lessons is not None:
        if not args.terms_from_lessons.is_file():
            print(f"lessons file not found: {args.terms_from_lessons}", file=sys.stderr)
            return 2
        derived = terms_from_lessons(args.terms_from_lessons)
        print(f"derived {len(derived)} term(s) from lessons: {args.terms_from_lessons}")
        terms.extend(t for t in derived if t not in terms)
    hits = scan(args.paths, terms, exclude_file=terms_file)
    if hits:
        print(f"LEAK ZERO CHECK FAILED: {len(hits)} hit(s)")
        for path, lineno, term in hits[:20]:
            print(f"  {path}:{lineno}: {term}")
        return 1
    print(f"leak zero check passed: {len(terms)} term(s) x {len(args.paths)} path(s), 0 hits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
