"""Design-document <-> code consistency checks (V2.1 chain, prose may never drift).

- SD §4.1 run state machine (mermaid ``stateDiagram-v2``) must carry exactly the
  edge set and state set registered in ``skill/registry/events.json``.
- SWD §3.3 module view must list exactly the ``auditkit/<pkg>/*.py`` modules.
- SWD §4 code blocks: every ``class`` named must exist in ``auditkit`` and every
  ``def`` listed under it must exist on that class; top-level ``def`` must exist
  as a module function.
- SWD §4.1 ``AuditService`` signatures must match the real parameter lists
  (names, order, keyword-only marker).
- SWR item table "← SDR" back-reference column must equal the primary SDR set
  of ``requirements_traceability_v2_1.json`` (supporting SDRs live in the matrix).
"""

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESIGN_DIR = REPO_ROOT / "docs" / "design"
SD_DOC = DESIGN_DIR / "SYSTEM_DESIGN_V2_1.md"
SWD_DOC = DESIGN_DIR / "SOFTWARE_DESIGN_V2_1.md"
SWR_DOC = DESIGN_DIR / "SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md"
TRACE_JSON = DESIGN_DIR / "requirements_traceability_v2_1.json"
EVENTS_JSON = REPO_ROOT / "skill" / "registry" / "events.json"
SCRIPTS_DIR = REPO_ROOT / "skill" / "scripts"
PKG_DIR = SCRIPTS_DIR / "auditkit"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _swd_section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def _python_blocks(text: str) -> list:
    return re.findall(r"```python\n(.*?)```", text, flags=re.S)


def _index_package() -> dict:
    """{name: [object, ...]} for every class/function defined in an auditkit module."""
    index: dict = {}
    for path in sorted(PKG_DIR.rglob("*.py")):
        rel = path.relative_to(SCRIPTS_DIR).with_suffix("")
        if rel.name == "__init__":
            continue
        mod_name = ".".join(rel.parts)
        mod = importlib.import_module(mod_name)
        for name, obj in vars(mod).items():
            if getattr(obj, "__module__", None) == mod_name and (inspect.isclass(obj) or inspect.isfunction(obj)):
                index.setdefault(name, []).append(obj)
    return index


def _split_params(raw: str) -> list:
    """Top-level comma split (brackets may nest), returning parameter names and ``*``."""
    parts, depth, buf = [], 0, ""
    for ch in raw:
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)
    names = []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        names.append("*" if p == "*" else re.split(r"[:=]", p, maxsplit=1)[0].strip())
    return names


def _real_params(func) -> list:
    out, kw_marked = [], False
    for p in inspect.signature(func).parameters.values():
        if p.name == "self":
            continue
        if p.kind is inspect.Parameter.KEYWORD_ONLY and not kw_marked:
            out.append("*")
            kw_marked = True
        out.append(p.name)
    return out


class TestDesignDocConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sd = SD_DOC.read_text(encoding="utf-8")
        cls.swd = SWD_DOC.read_text(encoding="utf-8")
        cls.events = json.loads(EVENTS_JSON.read_text(encoding="utf-8"))
        cls.index = _index_package()

    def test_sd_state_diagram_matches_registry(self):
        block = self.sd.split("stateDiagram-v2", 1)[1].split("```", 1)[0]
        edges = set(re.findall(r"^\s*(\[\*\]|\w+)\s*-->\s*(\w+)", block, flags=re.M))
        initial = {dst for src, dst in edges if src == "[*]"}
        diagram = {(s, d) for s, d in edges if s != "[*]"}
        registry = {(t["from"], t["to"]) for t in self.events["state_transitions"]}
        self.assertEqual(initial, {"preparing"}, "state diagram must start at preparing")
        self.assertEqual(
            diagram, registry,
            f"SD diagram missing edges {sorted(registry - diagram)}; "
            f"undeclared edges {sorted(diagram - registry)}",
        )
        states = {s for e in diagram for s in e}
        self.assertEqual(states, set(self.events["allowed_states"]))

    def test_swd_module_view_lists_every_module(self):
        view = _swd_section(self.swd, "### 3.3 模块视图", "**包间依赖方向")
        documented: dict = {}
        pkg = None
        for line in view.splitlines():
            m = re.match(r"^\s{2}(\w+)/\s+(.*)$", line)
            if m:
                pkg, rest = m.group(1), m.group(2)
            elif pkg and re.match(r"^\s{10,}\w+\.py", line):
                rest = line
            else:
                continue
            rest = rest.split("#", 1)[0]
            documented.setdefault(pkg, set()).update(re.findall(r"(\w+)\.py", rest))
        actual = {
            d.name: {p.stem for p in d.glob("*.py") if p.stem != "__init__"}
            for d in PKG_DIR.iterdir()
            if d.is_dir() and any(d.glob("*.py"))
        }
        self.assertEqual(set(documented), set(actual), "SWD §3.3 package set drifted")
        for name, mods in actual.items():
            self.assertEqual(
                documented[name], mods,
                f"SWD §3.3 {name}/: undocumented {sorted(mods - documented[name])}; "
                f"ghost {sorted(documented[name] - mods)}",
            )

    def test_swd_classes_and_methods_exist(self):
        body = _swd_section(self.swd, "## 4. 模块概要设计", "## 5. 关键机制时序")
        problems = []
        for block in _python_blocks(body):
            current: list = []
            for line in block.splitlines():
                cm = re.match(r"^class\s+([\w\s/]+?):", line)
                if cm:
                    current = [c.strip() for c in cm.group(1).split("/")]
                    for c in current:
                        if not any(inspect.isclass(o) for o in self.index.get(c, [])):
                            problems.append(f"class {c} not found in auditkit")
                elif line and not line[0].isspace():
                    current = []
                names = []
                for dm in re.finditer(r"def\s+([\w/]+)", line):
                    names += dm.group(1).split("/")
                names += re.findall(r"\)\s*/\s*(\w+)\(", line)
                for n in names:
                    if current:
                        for c in current:
                            classes = [o for o in self.index.get(c, []) if inspect.isclass(o)]
                            if classes and not any(hasattr(o, n) for o in classes):
                                problems.append(f"{c}.{n} not found")
                    elif not any(inspect.isfunction(o) for o in self.index.get(n, [])):
                        problems.append(f"module function {n} not found")
        self.assertEqual(problems, [], "SWD §4 names drifted from code")

    def test_swd_audit_service_signatures_match(self):
        from auditkit.app.service import AuditService

        block = _swd_section(self.swd, "### 4.1 ", "### 4.2 ")
        code = _python_blocks(block)[0]
        documented = re.findall(r"def\s+(\w+)\((.*?)\)\s*->", code, flags=re.S)
        self.assertTrue(documented, "no AuditService signatures parsed from SWD §4.1")
        for name, raw in documented:
            real = getattr(AuditService, name, None)
            self.assertIsNotNone(real, f"AuditService.{name} documented but missing")
            self.assertEqual(
                [p for p in _split_params(raw) if p != "self"], _real_params(real),
                f"SWD §4.1 AuditService.{name} signature drifted",
            )

    def test_swr_sdr_backrefs_equal_json_primary(self):
        mappings = json.loads(TRACE_JSON.read_text(encoding="utf-8"))["mappings"]
        primary: dict = {}
        for m in mappings:
            for w in m["primary_swr"]:
                primary.setdefault(w, set()).add(m["sdr"])
        text = SWR_DOC.read_text(encoding="utf-8")
        seen = set()
        for line in text.splitlines():
            m = re.match(r"^\|\s*\*\*`(SWR21-\d{3})`\*\*", line)
            if not m:
                continue
            cell = [c.strip() for c in line.strip().strip("|").split("|")][2]
            self.assertIn("←", cell, f"{m.group(1)} has no ← SDR back-reference")
            refs = set()
            for grp in re.findall(r"`SDR21-([^`]+)`", cell.split("←", 1)[1]):
                for a, b in re.findall(r"(\d{3})\s*\.\.\s*(\d{3})", grp):
                    refs |= {f"SDR21-{i:03d}" for i in range(int(a), int(b) + 1)}
                grp = re.sub(r"\d{3}\s*\.\.\s*\d{3}", "", grp)
                refs |= {f"SDR21-{n}" for n in re.findall(r"\d{3}", grp)}
            self.assertEqual(
                refs, primary.get(m.group(1), set()),
                f"{m.group(1)} ← SDR column drifted from JSON primary mapping",
            )
            seen.add(m.group(1))
        self.assertEqual(len(seen), 25)


if __name__ == "__main__":
    unittest.main()
