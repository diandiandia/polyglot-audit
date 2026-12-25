"""Signal scanning across source code files.

Implements DSR-015 / DSR-057 / SD-03 / SR-004:
- Line-by-line regex scanning for source, sink, guard, boundary, and config signals.
- Assigns signal strength (1-3).
- Records anchors and enforces overflow caps per file to prevent unbounded expansion.
- Hits are deterministically ordered by (line ascending, strength descending).
- Per-language signal definitions are loaded from
  ``knowledge/languages/<lang>/signals.json`` and merged into the scan config.
- File-level scan errors (OSError while reading) are counted and returned as
  coverage gaps instead of being silently swallowed.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-004  扫描信号排序（行号升序、强度降序）；按语言可配置，扫描失败计数不静默
#   绑定实现: DSR-057
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import ast
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Literal, Optional, Set, Tuple

from auditkit.contracts.errors import InvalidInputError


# Core common signal regexes per category
COMMON_SIGNALS = [
    # Source signals
    ("src_http_input", "source", 3, r"(request\.(form|args|json|body|data)|req\.(body|query|params)|http\.Request|r\.URL\.Query|getParameter|\$_GET|\$_POST)"),
    ("src_cli_env", "source", 2, r"(os\.environ|process\.env|System\.getenv|os\.Getenv|\$argv|\$_SERVER|sys\.argv)"),
    ("src_file_read", "source", 1, r"(open\(|readFile|ioutil\.ReadFile|FileInputStream|File\.read)"),

    # Sink signals
    ("sink_rce", "sink", 3, r"(exec\(|eval\(|system\(|popen\(|subprocess\.(Popen|run|call)|child_process\.exec|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os/exec)"),
    ("sink_sqli", "sink", 3, r"(execute\(|rawQuery\(|createQuery\(|query\()(?=.*(\%s|\{\}|\+|format|concat))"),
    ("sink_deser", "sink", 3, r"(pickle\.loads?|yaml\.load(?!\s*,\s*Loader=SafeLoader)|readObject\(|unserialize\(|Marshal\.load|BinaryFormatter)"),
    ("sink_path_traversal", "sink", 2, r"(os\.path\.join|path\.join|filepath\.Join|new File\()"),
    ("sink_dom_xss", "sink", 2, r"(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|Html\.Raw)"),

    # Guard signals
    ("guard_auth", "guard", 3, r"(@login_required|@authenticated|isAuthenticated|check_permission|authorize\(|verify_token)"),
    ("guard_sanitize", "guard", 2, r"(escape\(|sanitize\(|whitelist|allowed_hosts|validate_input|int\(|Number\()"),
    ("guard_csrf", "guard", 2, r"(csrf_protect|validate_csrf|CsrfToken)"),

    # Boundary signals
    ("boundary_ffi", "boundary", 3, r"(extern\s+\"C\"|cgo|ctypes|P/Invoke|NativeMethods|JNIEXPORT)"),
    ("boundary_subprocess", "boundary", 2, r"(subprocess|child_process|exec\.Command)"),

    # Config signals
    ("config_debug", "config", 2, r"(DEBUG\s*=\s*True|allow_all|insecure|skip_verify|TrustAll)"),
]


def compile_signals(raw_signals: List[Tuple[str, str, int, str]]) -> List[Tuple[str, str, int, Any]]:
    """Compile raw signal tuples into (id, kind, strength, pattern) rules.

    Invalid regexes are skipped rather than aborting the scan; deterministic
    input order yields deterministic rule order.

    Requirements: SWR-004(信号规则确定编译) / DSR-057 (support).
    """
    rules: List[Tuple[str, str, int, Any]] = []
    for sig_id, kind, strength, pattern_str in raw_signals:
        try:
            compiled = re.compile(pattern_str, re.IGNORECASE)
            rules.append((sig_id, kind, strength, compiled))
        except re.error:
            continue
    return rules


def load_language_signals(knowledge_dir: str | os.PathLike, language: str) -> List[Tuple[str, str, int, str]]:
    """Load per-language signal definitions for one language (DSR-057).

    Reads ``<knowledge_dir>/languages/<language>/signals.json``. Each entry
    must carry ``pattern_id``, ``pattern``; ``kind`` (default ``sink``) and
    ``strength`` (default 3) are optional. Returns an empty list when the
    file does not exist; raises InvalidInputError on unreadable or malformed
    JSON so the failure is visible instead of silently dropping signals.

    Requirements: SWR-004(按语言可配置信号) / DSR-057(加载失败可见).
    """
    if not language or language == "unknown":
        return []
    signals_path = Path(knowledge_dir) / "languages" / language / "signals.json"
    if not signals_path.exists():
        return []
    try:
        with open(signals_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        raise InvalidInputError(f"Cannot read language signals file {signals_path}: {e}")
    except ValueError as e:
        raise InvalidInputError(f"Malformed language signals JSON in {signals_path}: {e}")

    if not isinstance(data, list):
        raise InvalidInputError(f"Language signals file must contain a list: {signals_path}")

    raw: List[Tuple[str, str, int, str]] = []
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict) or not entry.get("pattern"):
            raise InvalidInputError(f"Invalid signal entry #{idx} in {signals_path}")
        if str(entry.get("status", "active")).strip().lower() == "deprecated":
            continue
        sig_id = entry.get("pattern_id") or f"{language}_{idx}"
        kind = entry.get("kind", "sink")
        try:
            strength = int(entry.get("strength", 3))
        except (ValueError, TypeError) as exc:
            raise InvalidInputError(f"Invalid signal strength at entry #{idx} in {signals_path}: {exc}") from exc
        raw.append((sig_id, kind, strength, entry["pattern"]))
    return raw


class SignalScanner:
    """Scans code lines for security signals."""

    def __init__(
        self,
        custom_signals: Optional[List[Tuple[str, str, int, str]]] = None,
        knowledge_dir: Optional[str | os.PathLike] = None,
        extension_dirs: Optional[List[str | os.PathLike]] = None,
    ) -> None:
        """Create a scanner.

        - ``custom_signals``: replacement global signal set (defaults to
          COMMON_SIGNALS).
        - ``knowledge_dir``: when set, per-language signals are lazily loaded
          from ``knowledge/languages/<lang>/signals.json`` and merged into the
          rules used for files of that language (DSR-057). Load failures are
          counted in ``language_load_errors``.
        - ``extension_dirs``: roots of explicitly enabled framework extension
          packs (SDR21-032); their ``languages/<lang>/signals.json`` rules are
          merged the same way. Without it only core signals apply.

        Requirements: SWR-004(信号扫描配置) / DSR-057 (support), SWR21-022.
        """
        self.knowledge_dir = knowledge_dir
        self.extension_dirs = list(extension_dirs or [])
        self.rules = compile_signals(custom_signals or COMMON_SIGNALS)
        self.language_rules: Dict[str, List[Tuple[str, str, int, Any]]] = {}
        self.language_load_errors: Dict[str, str] = {}
        self.language_hit_cap_counts: Dict[str, int] = {}

    def _rules_for_language(self, language: Optional[str]) -> List[Tuple[str, str, int, Any]]:
        """Return common rules merged with the language-specific rules.

        Requirements: SWR-004(语言规则合并) / DSR-057 (support).
        """
        if not language or language == "unknown" or (
            self.knowledge_dir is None and not self.extension_dirs
        ):
            return self.rules
        if language not in self.language_rules:
            compiled: List[Tuple[str, str, int, Any]] = []
            errors: List[str] = []
            roots = ([self.knowledge_dir] if self.knowledge_dir is not None else []) + self.extension_dirs
            for root in roots:
                try:
                    compiled.extend(compile_signals(load_language_signals(root, language)))
                except InvalidInputError as e:
                    errors.append(str(e))
            if errors:
                self.language_load_errors[language] = "; ".join(errors)
            self.language_rules[language] = compiled
        return self.rules + self.language_rules[language]

    def scan_file(
        self,
        relpath: str,
        lines: List[str],
        max_hits: int = 200,
        language: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Scan file lines for signals.

        Hits are deterministically ordered by (line ascending, strength
        descending); ties keep scan order. When the per-file cap is reached,
        an overflow record is returned and counted via
        ``language_hit_cap_counts`` for the file's language.

        Returns: (hits, overflow_record_if_any)

        Requirements: SWR-004(信号排序与上限) / DSR-015(行升序强度降序), DSR-057(命中上限计数).
        """
        rules = self._rules_for_language(language)
        hits: List[Dict[str, Any]] = []
        overflow: Optional[Dict[str, Any]] = None

        for line_idx, line in enumerate(lines, start=1):
            if len(hits) >= max_hits:
                overflow = {
                    "path": relpath,
                    "dimension": "signals",
                    "estimated_count": max(1, len(lines) - line_idx + 1),
                    "reason": f"Hit cap of {max_hits} signals reached in {relpath}",
                }
                self.language_hit_cap_counts[language or "unknown"] = (
                    self.language_hit_cap_counts.get(language or "unknown", 0) + 1
                )
                break

            hit_cap_now = False
            for rule_idx, (sig_id, kind, strength, regex) in enumerate(rules):
                match = regex.search(line)
                if match:
                    hits.append({
                        "path": relpath,
                        "line": line_idx,
                        "signal_id": sig_id,
                        "kind": kind,
                        "strength": strength,
                        "match_text": match.group(0)[:60],
                    })
                    if len(hits) >= max_hits:
                        if rule_idx + 1 < len(rules) or line_idx < len(lines):
                            hit_cap_now = True
                        break
            if hit_cap_now:
                overflow = {
                    "path": relpath,
                    "dimension": "signals",
                    "estimated_count": max(1, len(lines) - line_idx),
                    "reason": f"Hit cap of {max_hits} signals reached in {relpath}",
                }
                self.language_hit_cap_counts[language or "unknown"] = (
                    self.language_hit_cap_counts.get(language or "unknown", 0) + 1
                )
                break

        # DSR-015: deterministic order — by line, then strongest signal first.
        hits.sort(key=lambda h: (h["line"], -h["strength"]))
        return hits, overflow


def scan_snapshot_files(
    scanner: SignalScanner,
    files: List[Dict[str, Any]],
    snapshot_root: str | os.PathLike,
    max_hits: int = 200,
) -> Dict[str, Any]:
    """Scan snapshot files with honest error accounting (DSR-057 / DSR-013).

    Reads each inventoried file from ``snapshot_root`` and scans it with the
    language-appropriate rules. Read failures (OSError) are NOT silently
    swallowed: they are returned as gap records with reason ``read_failure``.

    Returns a dict with:
    - ``file_signals``: {path: [hit, ...]} (unreadable files map to [])
    - ``gaps``: [{path, reason, detail}, ...] read-failure gap records
    - ``overflows`` / ``overflow_count``: hit-cap overflow records
    - ``scan_error_count``: number of files that could not be read

    Requirements: SWR-004(扫描失败计数与缺口) / DSR-057(失败不静默), DSR-013(读失败缺口).
    """
    file_signals: Dict[str, List[Dict[str, Any]]] = {}
    gaps: List[Dict[str, Any]] = []
    overflows: List[Dict[str, Any]] = []

    for f in files:
        p = f["path"]
        if f.get("encoding") == "binary" or f.get("is_binary"):
            file_signals[p] = []
            continue
        language = f.get("language")
        src_file = Path(snapshot_root) / p
        try:
            with open(src_file, "r", encoding="utf-8", errors="replace") as sf:
                lines = sf.read().splitlines()
        except OSError as e:
            gaps.append({"path": p, "reason": "read_failure", "detail": str(e)})
            file_signals[p] = []
            continue

        hits, overflow = scanner.scan_file(p, lines, max_hits=max_hits, language=language)
        file_signals[p] = hits
        if overflow:
            overflows.append(overflow)

    return {
        "file_signals": file_signals,
        "gaps": gaps,
        "overflows": overflows,
        "overflow_count": len(overflows),
        "scan_error_count": len(gaps),
    }


FidelityKind = Literal["ast_exact", "tool_assisted", "heuristic_regex"]


class CallGraph:
    """Directed file/symbol call neighborhood index constructed during S0."""

    def __init__(self) -> None:
        self.edges: Dict[str, Set[str]] = {}
        self.reverse_edges: Dict[str, Set[str]] = {}
        self.symbols_by_file: Dict[str, List[Dict[str, Any]]] = {}

    def add_symbol(self, path: str, sym: Dict[str, Any]) -> None:
        self.symbols_by_file.setdefault(path, []).append(sym)

    def add_edge(self, src_node: str, dst_node: str) -> None:
        if not src_node or not dst_node or src_node == dst_node:
            return
        self.edges.setdefault(src_node, set()).add(dst_node)
        self.reverse_edges.setdefault(dst_node, set()).add(src_node)

    def neighbors(self, node: str, depth: int = 1) -> Set[str]:
        visited: Set[str] = {node}
        frontier: Set[str] = {node}
        for _ in range(max(1, depth)):
            next_f: Set[str] = set()
            for n in frontier:
                for nxt in self.edges.get(n, set()) | self.reverse_edges.get(n, set()):
                    if nxt not in visited:
                        visited.add(nxt)
                        next_f.add(nxt)
            frontier = next_f
            if not frontier:
                break
        visited.discard(node)
        return visited

    def to_dict(self) -> Dict[str, Any]:
        return {
            "edges": {k: sorted(v) for k, v in sorted(self.edges.items())},
            "symbols_by_file": self.symbols_by_file,
        }





class AstPythonSyntaxProvider:
    """Tier 1 exact syntax indexer for Python using stdlib `ast`."""

    fidelity: FidelityKind = "ast_exact"

    def __init__(self, snapshot_root: str | os.PathLike) -> None:
        self.snapshot_root = Path(snapshot_root)
        self._graph = CallGraph()

    def units(self, manifest: Any) -> List[Dict[str, Any]]:
        files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
        out: List[Dict[str, Any]] = []
        def_map: Dict[str, List[str]] = {}
        parsed_trees: List[Tuple[str, ast.AST, int]] = []

        for mf in files:
            if mf.get("is_binary") or mf.get("encoding") == "binary":
                continue
            if str(mf.get("language", "")).lower() != "python":
                continue
            rel = str(mf["path"])
            try:
                source = (self.snapshot_root / rel).read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError):
                # Mark inability to AST-parse honestly without faking exact bounds
                out.append(
                    {
                        "path": rel,
                        "fidelity": "heuristic_regex",
                        "symbols": [],
                        "line_count": int(mf.get("line_count", 0)),
                        "fallback_reason": "ast SyntaxError or unreadable",
                    }
                )
                continue

            symbols: List[Dict[str, Any]] = []
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    kind = "class" if isinstance(node, ast.ClassDef) else "function"
                    start = int(getattr(node, "lineno", 1))
                    end = int(getattr(node, "end_lineno", start) or start)
                    sym = {"name": node.name, "kind": kind, "path": rel, "line_start": start, "line_end": max(start, end)}
                    symbols.append(sym)
                    self._graph.add_symbol(rel, sym)
                    def_map.setdefault(node.name, []).append(rel)
            symbols.sort(key=lambda s: (s["line_start"], s["name"]))
            out.append(
                {
                    "path": rel,
                    "fidelity": "ast_exact",
                    "symbols": symbols,
                    "line_count": int(mf.get("line_count", 0)),
                }
            )
            parsed_trees.append((rel, tree, int(mf.get("line_count", 0))))

        # Second pass: link intra-repo call edges across files
        for rel, tree, _ in parsed_trees:
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    callee = ""
                    if isinstance(node.func, ast.Name):
                        callee = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        callee = node.func.attr
                    for dst_file in def_map.get(callee, []):
                        if dst_file != rel:
                            self._graph.add_edge(rel, dst_file)

        return out

    def neighborhoods(self) -> CallGraph:
        return self._graph


class HeuristicRegexSyntaxProvider:
    """Tier 3 brace/keyword heuristic chunker with fallback when AST/tools unavailable."""

    fidelity: FidelityKind = "heuristic_regex"

    SYMBOL_PATTERNS = (
        re.compile(r"^\s*(?:public|private|protected|internal|export|async|static|\s)*"
                   r"(?:def|function|func|fn|class|interface|struct|sub)\s+([A-Za-z_]\w*)"),
        re.compile(r"^\s*(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s+)?\("),
    )

    def __init__(self, snapshot_root: str | os.PathLike, languages: Optional[Set[str]] = None) -> None:
        self.snapshot_root = Path(snapshot_root)
        self.languages = {l.lower() for l in languages} if languages else None
        self._graph = CallGraph()

    def units(self, manifest: Any) -> List[Dict[str, Any]]:
        files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
        out: List[Dict[str, Any]] = []
        def_map: Dict[str, List[str]] = {}
        raw_texts: List[Tuple[str, List[str]]] = []

        for mf in files:
            if mf.get("is_binary") or mf.get("encoding") == "binary":
                continue
            lang = str(mf.get("language", "unknown")).lower()
            if self.languages is not None and lang not in self.languages:
                continue
            rel = str(mf["path"])
            try:
                lines = (self.snapshot_root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue

            raw_texts.append((rel, lines))
            symbols: List[Dict[str, Any]] = []
            for idx, line in enumerate(lines, start=1):
                for pat in self.SYMBOL_PATTERNS:
                    m = pat.match(line)
                    if m:
                        name = m.group(1)
                        sym = {
                            "name": name,
                            "kind": "symbol",
                            "path": rel,
                            "line_start": idx,
                            "line_end": idx,
                        }
                        symbols.append(sym)
                        self._graph.add_symbol(rel, sym)
                        def_map.setdefault(name, []).append(rel)
                        break
            # Expand line_end up to next symbol start - 1
            total = len(lines)
            for idx, sym in enumerate(symbols):
                next_start = symbols[idx + 1]["line_start"] - 1 if idx + 1 < len(symbols) else total
                sym["line_end"] = max(sym["line_start"], next_start)

            out.append(
                {
                    "path": rel,
                    "fidelity": "heuristic_regex",
                    "symbols": symbols,
                    "line_count": total,
                }
            )

        for rel, lines in raw_texts:
            joined = "\n".join(lines)
            for sym_name, owners in def_map.items():
                if re.search(rf"(?<!\w){re.escape(sym_name)}\s*\(", joined):
                    for owner in owners:
                        if owner != rel:
                            self._graph.add_edge(rel, owner)
        return out

    def neighborhoods(self) -> CallGraph:
        return self._graph


class ToolAssistedSyntaxProvider:
    """Tier 2 tool-assisted indexer receiving `probe_caps` & callback from `app` (zero `hosts` import)."""

    fidelity: FidelityKind = "tool_assisted"

    def __init__(
        self,
        snapshot_root: str | os.PathLike,
        probe_caps: Optional[Dict[str, Any]] = None,
        tool_executor: Optional[Callable[[str, List[str]], List[Dict[str, Any]]]] = None,
        languages: Optional[Set[str]] = None,
    ) -> None:
        self.snapshot_root = Path(snapshot_root)
        self.probe_caps = dict(probe_caps or {})
        self.tool_executor = tool_executor
        self.languages = {l.lower() for l in languages} if languages else None
        self._graph = CallGraph()
        self._fallback = HeuristicRegexSyntaxProvider(snapshot_root, languages=self.languages)

    def _syntax_feats(self) -> Any:
        # probe_caps arrives from app as {"tools": {tool: feature}, "capabilities":
        # {"syntax_frontends": {"features": {...}}}}; tests may pass the bare
        # {tool: feature} map. Accept all three shapes (SWR21-008 wiring).
        return (
            self.probe_caps.get("syntax_frontends")
            or self.probe_caps.get("tools")
            or (self.probe_caps.get("capabilities") or {}).get("syntax_frontends", {}).get("features")
            or self.probe_caps
        )

    def _tool_available_for(self, lang: str) -> Optional[str]:
        syntax_feats = self._syntax_feats()
        if not isinstance(syntax_feats, dict):
            return None
        ctags = syntax_feats.get("universal-ctags") or {}
        if isinstance(ctags, dict) and ctags.get("state") == "enforced":
            supported = ctags.get("supported_languages")
            if not supported or lang in {str(x).lower() for x in supported}:
                return "universal-ctags"
        if lang == "java":
            javac = syntax_feats.get("javac") or {}
            if isinstance(javac, dict) and javac.get("state") == "enforced":
                return "javac"
        if lang == "go":
            go_list = syntax_feats.get("go_list") or {}
            if isinstance(go_list, dict) and go_list.get("state") == "enforced":
                return "go_list"
        return None

    def _tool_version(self, tool: str) -> Optional[str]:
        syntax_feats = self._syntax_feats()
        feat = syntax_feats.get(tool) if isinstance(syntax_feats, dict) else None
        evidence = str((feat or {}).get("evidence") or "").split("; languages=")[0].strip()
        return evidence or None

    def units(self, manifest: Any) -> List[Dict[str, Any]]:
        files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
        if self.tool_executor is None:
            return self._fallback.units(manifest)

        by_tool: Dict[str, List[Dict[str, Any]]] = {}
        unassisted: List[Dict[str, Any]] = []
        for mf in files:
            if mf.get("is_binary") or mf.get("encoding") == "binary":
                continue
            lang = str(mf.get("language", "unknown")).lower()
            if self.languages is not None and lang not in self.languages:
                continue
            tool = self._tool_available_for(lang)
            if tool:
                by_tool.setdefault(tool, []).append(mf)
            else:
                unassisted.append(mf)

        out: List[Dict[str, Any]] = []
        for tool, mfs in by_tool.items():
            paths = [str(m["path"]) for m in mfs]
            try:
                parsed = self.tool_executor(tool, paths)
                if not isinstance(parsed, list):
                    raise ValueError("tool_executor returned invalid payload")
                by_path: Dict[str, List[Dict[str, Any]]] = {}
                root_str = str(self.snapshot_root) if self.snapshot_root else ""
                root_prefix = root_str.rstrip("/") + "/" if root_str else ""
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    p = str(item.get("path") or "")
                    # Probe tools emit paths exactly as invoked (absolute when
                    # the executor resolved them against the snapshot root);
                    # normalize back to manifest-relative keys (STR21-011 e2e).
                    if root_prefix and p.startswith(root_prefix):
                        p = p[len(root_prefix):]
                    sym_name = str(item.get("name") or item.get("symbol") or "").strip()
                    sym_kind = str(item.get("kind") or "unknown").strip() or "unknown"
                    try:
                        ls = int(item.get("line_start") or 0)
                        le = max(ls, int(item.get("line_end") or ls))
                    except (TypeError, ValueError):
                        ls, le = 0, 0
                    if not sym_name or not p or ls < 1:
                        continue
                    # Normalize to `unit.schema.json` $defs/symbol_ref (closed keys).
                    norm_sym = {
                        "name": sym_name,
                        "kind": sym_kind,
                        "path": p,
                        "line_start": ls,
                        "line_end": le,
                    }
                    item["path"] = p
                    by_path.setdefault(p, []).append(norm_sym)
                for mf in mfs:
                    p = str(mf["path"])
                    syms = by_path.get(p, [])
                    for s in syms:
                        self._graph.add_symbol(p, s)
                    entry = {
                        "path": p,
                        "fidelity": "tool_assisted",
                        "tool": tool,
                        "symbols": syms,
                        "line_count": int(mf.get("line_count", 0)),
                    }
                    tool_version = self._tool_version(tool)
                    if tool_version:
                        entry["tool_version"] = tool_version
                    out.append(entry)
            except Exception as exc:
                # Honest degradation to heuristic_regex on probe failure/refusal
                fb = HeuristicRegexSyntaxProvider(self.snapshot_root)
                fb_manifest = {"files": mfs}
                for entry in fb.units(fb_manifest):
                    entry["fallback_reason"] = f"{tool} failed: {exc}"
                    out.append(entry)
                for src, dsts in fb.neighborhoods().edges.items():
                    for d in dsts:
                        self._graph.add_edge(src, d)

        if unassisted:
            fb_res = self._fallback.units({"files": unassisted})
            out.extend(fb_res)
            for src, dsts in self._fallback.neighborhoods().edges.items():
                for d in dsts:
                    self._graph.add_edge(src, d)
        return out

    def neighborhoods(self) -> CallGraph:
        return self._graph


def build_syntax_index(
    manifest: Any,
    snapshot_root: str | os.PathLike,
    *,
    probe_caps: Optional[Dict[str, Any]] = None,
    tool_executor: Optional[Callable[[str, List[str]], List[Dict[str, Any]]]] = None,
    platform_matrix: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build 3-tier per-file symbol index, unified CallGraph, and `parse_fidelity_matrix`."""
    files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
    py_provider = AstPythonSyntaxProvider(snapshot_root)
    other_langs = {
        str(f.get("language", "unknown")).lower()
        for f in files
        if not f.get("is_binary") and str(f.get("language", "unknown")).lower() != "python"
    }
    tool_provider = ToolAssistedSyntaxProvider(
        snapshot_root, probe_caps=probe_caps, tool_executor=tool_executor, languages=other_langs
    )

    py_entries = py_provider.units(manifest)
    other_entries = tool_provider.units(manifest)

    merged_graph = CallGraph()
    for g in (py_provider.neighborhoods(), tool_provider.neighborhoods()):
        for src, dsts in g.edges.items():
            for d in dsts:
                merged_graph.add_edge(src, d)
        for p, syms in g.symbols_by_file.items():
            for s in syms:
                merged_graph.add_symbol(p, s)

    file_index: Dict[str, Dict[str, Any]] = {}
    for entry in py_entries + other_entries:
        file_index[entry["path"]] = entry

    plat_langs = (platform_matrix or {}).get("languages") or {}
    parse_fidelity_matrix: Dict[str, Dict[str, Any]] = {}
    for mf in files:
        if mf.get("is_binary") or mf.get("encoding") == "binary":
            continue
        lang = str(mf.get("language", "unknown"))
        entry = file_index.get(str(mf["path"]), {})
        fid = str(entry.get("fidelity") or ("ast_exact" if lang.lower() == "python" else "heuristic_regex"))
        plat_info = plat_langs.get(lang.lower(), {})
        existing = parse_fidelity_matrix.get(lang)
        # Worst fidelity wins honestly per language if any file fell back to heuristic_regex
        rank = {"ast_exact": 2, "tool_assisted": 1, "heuristic_regex": 0}
        if existing is None or rank.get(fid, 0) < rank.get(existing["fidelity"], 0):
            parse_fidelity_matrix[lang] = {
                "fidelity": fid,
                "platform_base": str(plat_info.get("platform_base") or lang),
                **({"tool": entry["tool"]} if entry.get("tool") else {}),
                **({"tool_version": entry["tool_version"]} if entry.get("tool_version") else {}),
                **({"reason": entry["fallback_reason"]} if entry.get("fallback_reason") else {}),
            }

    return {
        "file_index": file_index,
        "call_graph": merged_graph,
        "parse_fidelity_matrix": parse_fidelity_matrix,
    }


FRAMEWORK_ENTRY_PATTERNS = (
    ("route", re.compile(r"@(?:app|router|bp|Blueprint)\.(route|get|post|put|delete|patch)\b|app\.(get|post|use)\(|http\.HandleFunc|@RequestMapping|@GetMapping|@PostMapping")),
    ("middleware", re.compile(r"(middleware|before_request|after_request|OncePerRequestFilter|express\.Router|HandlerInterceptor)")),
    ("dependency_injection", re.compile(r"(@Injectable|@Autowired|@Component|Depends\(|Provider\(|@Bean)")),
)


def extract_framework_anchors(manifest: Any, snapshot_root: str | os.PathLike) -> List[Dict[str, Any]]:
    """Induce S0 framework entrypoint anchors (routes, middlewares, DI bindings) for S1 Recon."""
    files = list(getattr(manifest, "files", None) or (manifest.get("files", []) if isinstance(manifest, dict) else []))
    anchors: List[Dict[str, Any]] = []
    root = Path(snapshot_root)
    for mf in files:
        if mf.get("is_binary") or mf.get("encoding") == "binary":
            continue
        rel = str(mf["path"])
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            for role, pat in FRAMEWORK_ENTRY_PATTERNS:
                if pat.search(line):
                    anchors.append({"role": role, "path": rel, "line": idx, "snippet": line.strip()[:120]})
                    break
    return anchors
