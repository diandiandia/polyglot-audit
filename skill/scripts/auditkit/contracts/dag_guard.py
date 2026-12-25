"""Static AST import direction and SQLite ownership guard.

Enforces SOFTWARE_DESIGN_V2_1.md §3.3 strict acyclic package DAG and SWR21-005:
- app       -> {contracts, ledger, snapshot, inventory, hosts, analysis, knowledge, reporting}
- reporting -> {contracts, ledger, knowledge}
- analysis  -> {contracts, snapshot, inventory, knowledge}
- inventory -> {contracts, snapshot, knowledge}
- hosts     -> {contracts}
- ledger    -> {contracts}
- snapshot  -> {contracts}
- contracts -> {}
- knowledge -> {}
- Only `ledger` may import `sqlite3`.
- CLI entrypoint `skill/scripts/audit.py` may only import `auditkit.app` and `auditkit.contracts`.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from auditkit.contracts.types import Violation

ALLOWED_PACKAGE_DEPS: Dict[str, Set[str]] = {
    "app": {"contracts", "ledger", "snapshot", "inventory", "hosts", "analysis", "knowledge", "reporting"},
    "reporting": {"contracts", "ledger", "knowledge"},
    "analysis": {"contracts", "snapshot", "inventory", "knowledge"},
    "inventory": {"contracts", "snapshot", "knowledge"},
    "hosts": {"contracts"},
    "ledger": {"contracts"},
    "snapshot": {"contracts"},
    "contracts": set(),
    "knowledge": set(),
}

ALLOWED_ENTRYPOINT_PKGS: Set[str] = {"app", "contracts"}


def _extract_imports(
    py_file: Path,
    *,
    owner_pkg: Optional[str] = None,
) -> List[Tuple[str, int]]:
    """Return list of imported module strings (incl. relative & static dynamic imports) with 1-based lines."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imports: List[Tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((alias.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level > 0 and owner_pkg is not None:
                # Resolve relative imports within auditkit/<owner_pkg>/...
                parts = list(py_file.parts)
                try:
                    ak_idx = len(parts) - 1 - parts[::-1].index("auditkit")
                    pkg_parts = parts[ak_idx : -1]  # e.g. ["auditkit", "inventory", ...]
                except ValueError:
                    pkg_parts = ["auditkit", owner_pkg]
                up = node.level - 1
                base_parts = pkg_parts[: max(0, len(pkg_parts) - up)]
                if mod:
                    mod = ".".join(base_parts + mod.split("."))
                elif base_parts:
                    mod = ".".join(base_parts)
                imports.append((mod, node.lineno))
                for alias in node.names:
                    if alias.name != "*" and mod:
                        imports.append((f"{mod}.{alias.name}", node.lineno))
            else:
                imports.append((mod, node.lineno))
        elif isinstance(node, ast.Call):
            # Catch static literal __import__("sqlite3") / importlib.import_module("sqlite3")
            func_name = None
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                func_name = "__import__"
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                func_name = "import_module"
            if func_name and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                imports.append((node.args[0].value, node.lineno))
    return imports


def _pkg_from_auditkit_module(mod_name: str) -> Optional[str]:
    if not mod_name.startswith("auditkit."):
        return None
    parts = mod_name.split(".")
    if len(parts) >= 2 and parts[1] in ALLOWED_PACKAGE_DEPS:
        return parts[1]
    return None


def check_architecture_dag(
    scripts_root: Optional[Path] = None,
    *,
    packages: Optional[Set[str]] = None,
) -> List[Violation]:
    """Scan Python files under `scripts_root` and return any DAG or SQLite boundary violations."""
    root = Path(scripts_root) if scripts_root is not None else Path(__file__).resolve().parents[2]
    auditkit_dir = root / "auditkit"
    violations: List[Violation] = []

    if not auditkit_dir.is_dir():
        return violations

    for py_file in sorted(auditkit_dir.rglob("*.py")):
        rel = py_file.relative_to(auditkit_dir)
        if len(rel.parts) < 2:
            continue
        owner_pkg = rel.parts[0]
        if owner_pkg not in ALLOWED_PACKAGE_DEPS:
            continue
        if packages is not None and owner_pkg not in packages:
            continue

        allowed_targets = ALLOWED_PACKAGE_DEPS[owner_pkg]
        for mod_name, lineno in _extract_imports(py_file, owner_pkg=owner_pkg):
            if (mod_name == "sqlite3" or mod_name.startswith("sqlite3.")) and owner_pkg != "ledger":
                violations.append(
                    Violation(
                        path=f"{rel.as_posix()}:{lineno}",
                        message=f"package '{owner_pkg}' must not import '{mod_name}' (only ledger owns SQLite)",
                        rule_id="sqlite_ownership_violation",
                    )
                )
            target_pkg = _pkg_from_auditkit_module(mod_name)
            if target_pkg and target_pkg != owner_pkg and target_pkg not in allowed_targets:
                violations.append(
                    Violation(
                        path=f"{rel.as_posix()}:{lineno}",
                        message=f"forbidden import '{owner_pkg}' -> '{target_pkg}' ({mod_name})",
                        rule_id="dag_forbidden_import",
                    )
                )

    entry = root / "audit.py"
    if packages is None and entry.is_file():
        for mod_name, lineno in _extract_imports(entry):
            if mod_name == "sqlite3" or mod_name.startswith("sqlite3."):
                violations.append(
                    Violation(
                        path=f"audit.py:{lineno}",
                        message="audit.py must not import sqlite3 directly; delegate via AuditService",
                        rule_id="sqlite_ownership_violation",
                    )
                )
            target_pkg = _pkg_from_auditkit_module(mod_name)
            if target_pkg and target_pkg not in ALLOWED_ENTRYPOINT_PKGS:
                violations.append(
                    Violation(
                        path=f"audit.py:{lineno}",
                        message=f"audit.py cannot bypass AuditService to import 'auditkit.{target_pkg}'",
                        rule_id="entrypoint_bypass",
                    )
                )

    return violations


