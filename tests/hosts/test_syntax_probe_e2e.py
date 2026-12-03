"""STR21-011: tool_assisted tier end-to-end through the REAL probe machinery.

Unlike the unit tests that pass a fake executor callable, this suite puts a
simulated ``ctags`` binary on PATH and exercises the whole production chain:

    probe_syntax_tools (registry version gate) -> ProbeRegistry.build_probe
    (argv_profile/env/resource caps) -> build_syntax_executor (subprocess)
    -> _parse_probe_symbols -> ToolAssistedSyntaxProvider (tool_assisted
    fidelity) -- plus honest degradation when the binary disappears.

Only the binary is simulated; every layer above it is production code.
Run from tests/hosts/.
"""

import os
import shutil
import stat
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from auditkit.hosts.probes import probe_syntax_tools
from auditkit.hosts.capabilities import FeatureState
from auditkit.inventory.signals import ToolAssistedSyntaxProvider
from auditkit.hosts.probes import build_syntax_executor

CTAGS_FAKE = (
    "#!/usr/bin/python3\n"
    "import json, sys\n"
    "from pathlib import Path\n"
    "args = sys.argv[1:]\n"
    "if '--version' in args:\n"
    "    print('Universal Ctags 5.9.0')\n"
    "    raise SystemExit(0)\n"
    "# Profile invocation: everything after '--' is file list.\n"
    "files = args[args.index('--') + 1:] if '--' in args else []\n"
    "for f in files:\n"
    "    p = Path(f)\n"
    "    try:\n"
    "        lines = p.read_text(encoding='utf-8', errors='replace').splitlines()\n"
    "    except OSError:\n"
    "        continue\n"
    "    for i, line in enumerate(lines, start=1):\n"
    "        s = line.strip()\n"
    "        if s.startswith('int ') or s.startswith('void '):\n"
    "            name = s.split('(')[0].split()[-1]\n"
    "            print(json.dumps({'name': name, 'path': str(p), 'line': i, 'end': i + 3, 'kind': 'function'}))\n"
    "raise SystemExit(0)\n"
)

class TestToolAssistedEndToEnd(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ctags-e2e-"))
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        fake = self.bin_dir / "ctags"
        fake.write_text(CTAGS_FAKE, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        # Target source tree
        self.src = self.tmp / "src"
        self.src.mkdir()
        (self.src / "native.c").write_text(
            "int compute(int x) {\n    return x * 2;\n}\n\nvoid reset(void) {\n}\n",
            encoding="utf-8",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _with_fake_path(self):
        return unittest.mock.patch.dict(os.environ, {"PATH": str(self.bin_dir)})

    def test_registry_gate_promotes_simulated_ctags_to_enforced(self):
        with self._with_fake_path():
            caps = probe_syntax_tools()
        ctags = caps.get("universal-ctags") or {}
        self.assertEqual(ctags.get("state"), FeatureState.ENFORCED, ctags)
        # SDR21-022: version and registered language set are recorded.
        self.assertIn("Universal Ctags 5.9.0", ctags.get("evidence", ""))
        self.assertIn("languages=C,C++", ctags.get("evidence", ""))

    def test_executor_and_provider_produce_tool_assisted_fidelity(self):
        with self._with_fake_path():
            caps = probe_syntax_tools()
            executor = build_syntax_executor(snapshot_root=str(self.src))
            provider = ToolAssistedSyntaxProvider(
                self.src,
                probe_caps={"tools": caps},
                tool_executor=executor,
                languages={"c"},
            )
            manifest = {"files": [
                {"path": "native.c", "language": "c", "line_count": 6, "bytes": 60},
            ]}
            units = provider.units(manifest)
        self.assertTrue(units)
        entry = units[0]
        self.assertEqual(entry["fidelity"], "tool_assisted")
        self.assertEqual(entry["tool"], "universal-ctags")
        self.assertEqual(entry["tool_version"], "Universal Ctags 5.9.0")
        symbols = entry["symbols"]
        self.assertTrue(any(s["symbol"] == "compute" for s in symbols), symbols)
        self.assertTrue(all(s["line_start"] >= 1 for s in symbols))

    def test_fidelity_matrix_records_tool_version(self):
        from auditkit.inventory.signals import build_syntax_index

        with self._with_fake_path():
            caps = probe_syntax_tools()
            executor = build_syntax_executor(snapshot_root=str(self.src))
            res = build_syntax_index(
                {"files": [{"path": "native.c", "language": "c", "line_count": 6, "bytes": 60}]},
                self.src,
                probe_caps={"tools": caps},
                tool_executor=executor,
            )
        entry = res["parse_fidelity_matrix"]["c"]
        self.assertEqual(entry["fidelity"], "tool_assisted")
        self.assertEqual(entry["tool_version"], "Universal Ctags 5.9.0")

    def test_missing_binary_degrades_honestly_to_heuristic_regex(self):
        # Empty PATH: no ctags -> registry marks unknown -> provider falls back.
        empty = self.tmp / "empty-bin"
        empty.mkdir()
        with unittest.mock.patch.dict(os.environ, {"PATH": str(empty)}):
            caps = probe_syntax_tools()
            executor = build_syntax_executor(snapshot_root=str(self.src))
            provider = ToolAssistedSyntaxProvider(
                self.src,
                probe_caps={"tools": caps},
                tool_executor=executor,
                languages={"c"},
            )
            units = provider.units({"files": [
                {"path": "native.c", "language": "c", "line_count": 6, "bytes": 60},
            ]})
        self.assertTrue(units)
        self.assertEqual(units[0]["fidelity"], "heuristic_regex")

    def test_executor_refuses_profile_tampering(self):
        from auditkit.hosts.probes import ProbeRegistry
        from auditkit.contracts.errors import ProbeRefusedError

        with self._with_fake_path():
            reg = ProbeRegistry()
            with self.assertRaises(ProbeRefusedError):
                reg.build_probe(
                    "universal-ctags",
                    ["native.c"],
                    tmpdir=str(self.tmp),
                    extra_args=("--langmap=c=.evil",),
                )



if __name__ == "__main__":
    unittest.main()
