"""File inclusion, default exclusion rules, and user overrides.

Implements DSR-014 / DSR-054 / SD-03 / SR-004:
- Default exclusions: vcs, dependencies, build outputs, binaries, test suites.
- User overrides with documented reasons.
- Positive include scope: an explicit ``scope.include`` list (other than the
  universal ``["*"]``) narrows the inventory — a regular file matching none of
  the include patterns is excluded with an explicit reason (L-13 / O-10).
- Never falsely counts excluded files as security-reviewed.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-004  纳入/排除规则与原因记录；错误排除不得计入安全覆盖
#   绑定实现: DSR-054
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import fnmatch
import os
import re
from typing import Any, Dict, List, Optional, Tuple


def _strip_dot_slash_prefix(value: str) -> str:
    """Remove a literal leading ``./`` (repeated), preserving dotfile names.

    ``str.lstrip("./")`` strips the character *set* ``{'.', '/'}``, so it mangles
    dotfiles: ``".env".lstrip("./") == "env"``. Patterns like ``.env`` must stay
    intact so root and nested dotfiles keep matching (and non-dot files named
    ``env`` are never wrongly excluded).
    """
    while value.startswith("./"):
        value = value[2:]
    return value


def _glob_matches(relpath: str, pattern: str) -> bool:
    """Match a normalized relative path using segment-aware ``*`` and recursive ``**``.

    Python's stdlib ``fnmatch("dir/a.rs", "dir/**/*.rs")`` requires a literal slash
    between ``dir`` and ``a.rs`` after ``**``, silently skipping top-level files.
    """
    norm_path = _strip_dot_slash_prefix(relpath.replace("\\", "/"))
    norm_pat = _strip_dot_slash_prefix(pattern.replace("\\", "/"))

    def translate(path_pattern: str) -> str:
        parts = ["^"]
        i = 0
        while i < len(path_pattern):
            if path_pattern.startswith("**/", i):
                parts.append("(?:.*/)?")
                i += 3
            elif path_pattern.startswith("**", i):
                parts.append(".*")
                i += 2
            elif path_pattern[i] == "*":
                parts.append("[^/]*")
                i += 1
            elif path_pattern[i] == "?":
                parts.append("[^/]")
                i += 1
            elif path_pattern[i] == "[":
                end = i + 1
                if end < len(path_pattern) and path_pattern[end] == "!":
                    end += 1
                if end < len(path_pattern) and path_pattern[end] == "]":
                    end += 1
                while end < len(path_pattern) and path_pattern[end] != "]":
                    end += 1
                if end < len(path_pattern):
                    translated = fnmatch.translate(path_pattern[i : end + 1])
                    parts.append("(?!/)" + translated[4:-3])
                    i = end + 1
                else:
                    parts.append(r"\[")
                    i += 1
            else:
                parts.append(re.escape(path_pattern[i]))
                i += 1
        parts.append(r"\Z")
        return "".join(parts)

    if re.match(translate(norm_pat), norm_path, flags=re.DOTALL):
        return True
    return "/" not in norm_pat and re.match(
        translate(norm_pat), os.path.basename(norm_path), flags=re.DOTALL
    ) is not None

DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "vendor",
    "third_party",
    "extern",
    "bower_components",
    "dist",
    "build",
    "out",
    "target",
    "bin",
    "obj",
    "__pycache__",
    ".pytest_cache",
    ".idea",
    ".vscode",
}

# Directory names that indicate generated/vendor build output (DSR-054
# classification "generated", as opposed to generic "directory_rule").
GENERATED_DIRS = {
    "node_modules",
    "vendor",
    "third_party",
    "extern",
    "bower_components",
    "dist",
    "build",
    "out",
    "target",
    "bin",
    "obj",
}

# Archive extensions (DSR-054 classification "archive").
ARCHIVE_EXTENSIONS = {
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".tgz",
}

DEFAULT_EXCLUDED_EXTENSIONS = {
    # Binaries & compiled
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".class",
    ".jar",
    ".war",
    ".pyc",
    ".pyo",
    ".o",
    ".a",
    ".whl",
    # Media & docs
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    # Lockfiles & minified
    ".min.js",
    ".min.css",
}


class ExclusionRules:
    """Manages file exclusion decisions."""

    # The universal include list: identical semantics to no include list at
    # all (everything stays inside the inventory), preserved verbatim so
    # existing configurations that spell "no narrowing" as ["*"] are unaffected.
    UNIVERSAL_INCLUDE = ["*"]

    def __init__(
        self,
        user_includes: Optional[List[str]] = None,
        user_excludes: Optional[List[str]] = None,
        include_tests: bool = False,
    ) -> None:
        """Store user overrides and the test-inclusion switch.

        Requirements: SWR-004(用户覆盖与开关) / DSR-054 (support).
        """
        self.user_includes = user_includes or []
        self.user_excludes = user_excludes or []
        self.include_tests = include_tests

    def _matches_include(self, relpath: str) -> bool:
        """Return True when relpath matches any include pattern.

        Supports both ``dir/**/*.ext`` (matching zero or more intermediate dirs,
        including top-level ``dir/file.ext``) and basename patterns like ``Makefile``.

        Requirements: SWR-004(纳入范围) / SR-004(SD-03 范围语义).
        """
        return any(_glob_matches(relpath, pattern) for pattern in self.user_includes)

    def evaluate(self, relpath: str) -> Tuple[bool, str]:
        """Determine whether a file is excluded (`(True, reason)` or `(False, '')`).

        V2.1 rule (SWR21-007): hygiene exclusions (VCS metadata, build/dependency
        directories, binary/archive/minified assets) ALWAYS take priority over
        `user_includes` so `.git/` or compiled binaries never slip into snapshots
        or units even when explicitly listed in `include`.
        """
        excluded, _rule, reason = self.evaluate_with_rule(relpath)
        return excluded, reason

    def evaluate_with_rule(self, relpath: str) -> Tuple[bool, str, str]:
        """Return `(is_excluded, rule_id, reason)` satisfying G0 explicit exclusion accounting."""
        parts = relpath.replace("\\", "/").split("/")
        basename = parts[-1] if parts else ""
        _, ext = os.path.splitext(basename)
        ext_lower = ext.lower()

        # 1. Non-overridable hygiene rules (VCS / build artifacts / binaries / minified)
        for part in parts[:-1]:
            if part in (".git", ".hg", ".svn"):
                return True, "hygiene_vcs", f"Inside excluded directory: {part}"
            if part in DEFAULT_EXCLUDED_DIRS:
                return True, "hygiene_build", f"Inside excluded directory: {part}"

        if ext_lower in ARCHIVE_EXTENSIONS:
            return True, "hygiene_archive", f"Excluded archive extension: {ext}"
        if ext_lower in DEFAULT_EXCLUDED_EXTENSIONS:
            return True, "hygiene_binary", f"Excluded binary/media extension: {ext}"
        if basename.endswith(".min.js") or basename.endswith(".min.css"):
            return True, "hygiene_minified", "Excluded minified bundle"

        # 2. User exclude rule
        for pattern in self.user_excludes:
            if _glob_matches(relpath, pattern):
                return True, "user_exclude", f"Matched user exclude pattern: {pattern}"

        # 3. Positive include scope (narrowing filter)
        include_active = bool(self.user_includes) and self.user_includes != self.UNIVERSAL_INCLUDE
        if include_active and not self._matches_include(relpath):
            return True, "outside_include_scope", "Outside user include scope"

        # 4. Test directory/file check (unless explicitly included)
        if not self.include_tests:
            for part in parts[:-1]:
                if part.lower() in ("test", "tests", "spec", "specs"):
                    return True, "hygiene_test", f"Default excluded test directory: {part}"
            if (
                basename.startswith("test_")
                or basename.endswith("_test.go")
                or basename.endswith(".test.js")
                or basename.endswith(".test.ts")
                or basename.endswith(".spec.js")
                or basename.endswith(".spec.ts")
            ):
                return True, "hygiene_test", f"Default excluded test file: {basename}"

        return False, "", ""


def classify_exclusion_reason(reason: str) -> str:
    """Map an exclusion reason string to a DSR-054 category.

    Categories: directory_rule / generated / test / binary / archive /
    user_rule / symlink / other.

    Requirements: SWR-004(排除原因归类) / DSR-054(分类清点结果).
    """
    reason_lower = (reason or "").lower()
    if "archive extension" in reason_lower:
        return "archive"
    if "binary/media extension" in reason_lower:
        return "binary"
    if "minified bundle" in reason_lower:
        return "generated"
    if "test" in reason_lower:
        return "test"
    if "inside excluded directory" in reason_lower:
        dir_name = reason.rsplit(":", 1)[-1].strip()
        if dir_name in GENERATED_DIRS:
            return "generated"
        return "directory_rule"
    if "user exclude" in reason_lower or "user include" in reason_lower:
        # Covers both "Matched user exclude pattern" and the positive-scope
        # reason "Outside user include scope": both are user-scope decisions.
        return "user_rule"
    if "symlink" in reason_lower:
        return "symlink"
    return "other"


def inclusion_summary(manifest: Any) -> Dict[str, int]:
    """Aggregate inventory counts by inclusion/exclusion category (DSR-054).

    Buckets every manifest file into one of:
    - ``included``          : inventoried with a recognized language
    - ``unknown_extension`` : inventoried but language unknown
    and every excluded file into: directory_rule / generated / test /
    binary / archive / user_rule / symlink / other.

    Never counts excluded files as security-reviewed coverage.

    Requirements: SWR-004(排除不计安全覆盖) / DSR-054(分类汇总对账).
    """
    summary: Dict[str, int] = {
        "included": 0,
        "unknown_extension": 0,
        "excluded_total": 0,
        "directory_rule": 0,
        "generated": 0,
        "test": 0,
        "binary": 0,
        "archive": 0,
        "user_rule": 0,
        "symlink": 0,
        "other": 0,
    }
    for f in manifest.files:
        if f.get("language", "unknown") == "unknown":
            summary["unknown_extension"] += 1
        else:
            summary["included"] += 1
    for e in manifest.excluded:
        summary["excluded_total"] += 1
        summary[classify_exclusion_reason(e.get("reason", ""))] += 1
    return summary
