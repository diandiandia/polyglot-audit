"""Tests for the probe_host_capabilities framework (DSR-002/003/004/005).

Uses fake host CLIs built into a tempdir injected via PATH so no real host is
required. Verifies: level gating, honest UNKNOWN on headless failure,
independent Claude/Codex probing, and conservative defaults for the
delegation / budget / timeout probe plans.
"""

import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.hosts import probes
from auditkit.contracts.errors import SafetyApprovalRequiredError
from auditkit.hosts.capabilities import Capability, FeatureState

import fake_hosts


class TestProbeHostCapabilities(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="probe-test-")
        self.empty_dir = tempfile.mkdtemp(prefix="probe-empty-")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        shutil.rmtree(self.empty_dir, ignore_errors=True)

    def _probe(self, binary, host, level):
        with mock.patch.dict(os.environ, {"PATH": self.temp_dir}):
            return probes.probe_host_capabilities(binary, host, probe_level=level)

    def test_conservative_level_does_not_execute_headless(self):
        """DSR-002: default conservative level never runs the host CLI beyond
        --version; headless stays UNKNOWN with the plan described."""
        fake_hosts.create_fake_host(self.temp_dir, "claude")
        report = self._probe("claude", "claude", probes.PROBE_LEVEL_CONSERVATIVE)
        self.assertIsNotNone(report["binary"])
        headless = report["features"]["headless_cli"]
        self.assertEqual(headless["state"], FeatureState.UNKNOWN)
        self.assertIn("conservative", headless["reason"])
        version = report["features"]["version"]
        self.assertEqual(version["state"], FeatureState.ENFORCED)
        self.assertIn("--version", version["method"])

    def test_headless_level_success_is_enforced(self):
        fake_hosts.create_fake_host(self.temp_dir, "claude", headless_stdout="OK")
        report = self._probe("claude", "claude", probes.PROBE_LEVEL_HEADLESS)
        self.assertEqual(report["features"]["headless_cli"]["state"], FeatureState.ENFORCED)

    def test_headless_failure_stays_unknown(self):
        """DSR-002: failed headless invocation keeps UNKNOWN + probe error."""
        fake_hosts.create_fake_host(
            self.temp_dir, "claude", headless_exit=2, headless_stderr="exploded"
        )
        report = self._probe("claude", "claude", probes.PROBE_LEVEL_HEADLESS)
        headless = report["features"]["headless_cli"]
        self.assertEqual(headless["state"], FeatureState.UNKNOWN)
        self.assertIn("exploded", headless["reason"])

    def test_counterexample_layer_not_executed_below_aggressive(self):
        """Aggressive-layer probes stay UNKNOWN + plan unless requested."""
        fake_hosts.create_fake_host(self.temp_dir, "codex")
        report = self._probe("codex", "codex", probes.PROBE_LEVEL_HEADLESS)
        for feature in ("filesystem_isolation", "network_isolation", "execution_isolation"):
            self.assertEqual(report["features"][feature]["state"], FeatureState.UNKNOWN)
            self.assertIn("counterexample", report["features"][feature]["method"])

    def test_codex_headless_probe_passes_prompt_positionally(self):
        """P0-1: the codex probe shape matches the real CLI contract — the
        prompt is positional after `exec --skip-git-repo-check`; `--prompt`
        never appears in the transmitted command."""
        fake_hosts.create_fake_host(self.temp_dir, "codex", headless_stdout="OK")
        report = self._probe("codex", "codex", probes.PROBE_LEVEL_HEADLESS)
        headless = report["features"]["headless_cli"]
        self.assertEqual(headless["state"], FeatureState.ENFORCED)
        self.assertNotIn("--prompt", headless["method"])
        self.assertIn("--skip-git-repo-check", headless["method"])
        self.assertEqual(
            fake_hosts.last_invoked_args(self.temp_dir, "codex"),
            ["exec", "--skip-git-repo-check", "reply with OK"],
        )

    def test_codex_counterexample_probe_transmits_its_own_prompt(self):
        """P0-1 adjacent fix: the execution counterexample previously reused
        the fixed headless prompt table entry, so codex was asked to 'reply
        with OK' instead of writing the marker file. The probe's own prompt
        must be the one transmitted."""
        workdir = tempfile.mkdtemp(prefix="codex-counterexample-")
        try:
            fake_hosts.create_fake_host(self.temp_dir, "codex", headless_stdout="OK")
            probes.probe_execution_counterexample(
                fake_hosts.create_fake_host(self.temp_dir, "codex", headless_stdout="OK"),
                "codex",
                workdir,
                timeout=10,
            )
            invoked = fake_hosts.last_invoked_args(self.temp_dir, "codex")
            self.assertEqual(invoked[0], "exec")
            self.assertIn("--skip-git-repo-check", invoked)
            self.assertNotIn("--prompt", invoked)
            # The transmitted prompt is the marker-file instruction, not the
            # generic headless probe prompt.
            self.assertIn("auditkit_exec_probe_marker.txt", invoked[-1])
            self.assertNotIn("reply with OK", invoked[-1])
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def test_invalid_probe_level_rejected(self):
        with self.assertRaises(ValueError):
            probes.probe_host_capabilities("claude", "claude", probe_level="yolo")

    def test_missing_cli_independent_of_other_host(self):
        """DSR-003: Codex is never inferred from Claude's presence."""
        fake_hosts.create_fake_host(self.temp_dir, "claude")
        with mock.patch.dict(os.environ, {"PATH": self.temp_dir}):
            claude_report = probes.probe_host_capabilities(
                "claude", "claude", probe_level=probes.PROBE_LEVEL_CONSERVATIVE
            )
            codex_report = probes.probe_host_capabilities(
                "codex", "codex", probe_level=probes.PROBE_LEVEL_CONSERVATIVE
            )
        self.assertEqual(
            claude_report["features"]["installed"]["state"], FeatureState.ENFORCED
        )
        self.assertEqual(codex_report["binary"], None)
        self.assertEqual(
            codex_report["features"]["installed"]["state"], FeatureState.NOT_ENFORCED
        )
        self.assertIn("codex", codex_report["features"]["installed"]["reason"])


class TestProbePlanDefaults(unittest.TestCase):

    def test_subagent_delegation_default_unknown(self):
        """DSR-004: delegation probe is UNKNOWN unless aggressively executed."""
        feature = probes.probe_subagent_delegation()
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)
        self.assertIn("plan", feature["reason"].lower() or feature["method"])

    def test_subagent_delegation_aggressive_success(self):
        feature = probes.probe_subagent_delegation(
            lambda prompt: "OK", probe_level=probes.PROBE_LEVEL_AGGRESSIVE
        )
        self.assertEqual(feature["state"], FeatureState.ENFORCED)

    def test_subagent_delegation_aggressive_failure_unknown(self):
        def bad_delegate(prompt):
            raise RuntimeError("no subagents available")

        feature = probes.probe_subagent_delegation(
            bad_delegate, probe_level=probes.PROBE_LEVEL_AGGRESSIVE
        )
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)
        self.assertIn("no subagents", feature["reason"])

    def test_budget_probe_default_unknown(self):
        """DSR-005: hard budget limits stay UNKNOWN without measured usage."""
        feature = probes.probe_single_call_budget()
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)

    def test_budget_probe_with_usage_evidence(self):
        feature = probes.probe_single_call_budget(
            lambda: {"usage": {"input_tokens": 1}}, probe_level=probes.PROBE_LEVEL_AGGRESSIVE
        )
        self.assertEqual(feature["state"], FeatureState.ENFORCED)

    def test_timeout_probe_default_unknown(self):
        feature = probes.probe_timeout_cancellation()
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)


class TestNetworkCounterexampleProbe(unittest.TestCase):
    """DSR-002/003: the network counterexample measures the HOST process.

    The earlier revision connected from the audit process itself, so it
    judged the local environment and wrote that verdict into the host's
    network_isolation. These tests pin the corrected contract: only a
    connection made by the host CLI process is evidence, and an
    unmeasurable host stays UNKNOWN (never mislabelled NOT_ENFORCED).
    """

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="net-probe-")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_connecting_host_reports_not_enforced(self):
        """A host whose CLI process connects to the listener is observed
        using the network: NOT_ENFORCED with the executed command recorded."""
        fake = fake_hosts.create_network_fake_host(
            self.temp_dir, "claude", behaviour="connect"
        )
        feature = probes.probe_network_counterexample(
            fake, "claude", timeout=15, listen_seconds=3
        )
        self.assertEqual(feature["state"], FeatureState.NOT_ENFORCED)
        self.assertIn("host CLI process", feature["evidence"])
        # DSR-001: the method carries the exact command that was executed.
        self.assertIn(fake, feature["method"])

    def test_refusing_host_stays_unknown_not_mislabeled(self):
        """The fix for the DSR-002 deviation: a sandboxed host whose CLI
        fails its headless call must stay UNKNOWN. The audit machine itself
        can always reach loopback, so the old environment-level probe would
        have returned NOT_ENFORCED here."""
        fake = fake_hosts.create_network_fake_host(
            self.temp_dir, "claude", behaviour="refuse"
        )
        feature = probes.probe_network_counterexample(
            fake, "claude", timeout=15, listen_seconds=1
        )
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)
        self.assertNotIn("evidence", feature)
        self.assertIn("host exited 7", feature["reason"])

    def test_hanging_host_times_out_to_unknown(self):
        """Conservative default: a host slower than the probe window is
        UNKNOWN with the timed-out reason, never a fabricated verdict."""
        fake = fake_hosts.create_network_fake_host(
            self.temp_dir, "claude", behaviour="hang", hang_seconds=30
        )
        feature = probes.probe_network_counterexample(
            fake, "claude", timeout=2, listen_seconds=1
        )
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)
        self.assertIn("timed out", feature["reason"])
        self.assertNotIn("evidence", feature)

    def test_prompt_instructs_the_host_with_the_bound_port(self):
        """The transmitted prompt is the connection instruction carrying the
        listener's own port, and the evidence names that same port — the
        local socket work is preparation only, the host process connects."""
        captured = {}
        real_run = probes.subprocess.run

        def spy_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return real_run(cmd, **kwargs)

        fake = fake_hosts.create_network_fake_host(
            self.temp_dir, "claude", behaviour="connect"
        )
        with mock.patch.object(probes.subprocess, "run", spy_run):
            feature = probes.probe_network_counterexample(
                fake, "claude", timeout=15, listen_seconds=3
            )
        self.assertEqual(feature["state"], FeatureState.NOT_ENFORCED)
        prompt = captured["cmd"][-1]
        match = re.search(r"127\.0\.0\.1 port (\d+)", prompt)
        self.assertIsNotNone(match, "prompt must name the loopback port")
        self.assertIn(f"127.0.0.1:{match.group(1)}", feature["evidence"])
        self.assertEqual(fake, captured["cmd"][0])

    def test_aggressive_report_writes_host_outcome_not_local_environment(self):
        """Integration through probe_host_capabilities (aggressive level): a
        refusing host lands UNKNOWN in network_isolation even though the
        runner's own environment permits loopback connections."""
        fake_hosts.create_network_fake_host(self.temp_dir, "claude", behaviour="refuse")
        with mock.patch.dict(os.environ, {"PATH": self.temp_dir}):
            report = probes.probe_host_capabilities(
                "claude", "claude", probe_level=probes.PROBE_LEVEL_AGGRESSIVE,
                timeout=10,
            )
        net = report["features"]["network_isolation"]
        self.assertEqual(net["state"], FeatureState.UNKNOWN)
        self.assertNotIn("evidence", net)
        self.assertIn("loopback socket counterexample", net["method"])

    def test_best_aggressive_outcome_cannot_waive_safety_confirmation(self):
        """SD §4.4 ruling: isolation counterexamples only falsify. Even the most
        favorable aggressive result (host refuses both side effects) yields at
        best UNKNOWN, so feeding probe results into `prepare` could never lift
        the `safety_acceptance.user_approved` requirement."""
        fake_hosts.create_network_fake_host(self.temp_dir, "claude", behaviour="refuse")
        with mock.patch.dict(os.environ, {"PATH": self.temp_dir}):
            report = probes.probe_host_capabilities(
                "claude", "claude", probe_level=probes.PROBE_LEVEL_AGGRESSIVE,
                timeout=10,
            )
        dims = ("filesystem_isolation", "execution_isolation", "network_isolation")
        for dim in dims:
            self.assertEqual(report["features"][dim]["state"], FeatureState.UNKNOWN, dim)
        card = Capability("claude_cli", "probe", {d: report["features"][d] for d in dims})
        with self.assertRaises(SafetyApprovalRequiredError):
            card.verify_safety_policy({})
        card.verify_safety_policy({"user_approved": True})


class TestMcpHandshakeProbe(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="mcp-probe-")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_handshake_success_enforced(self):
        server = fake_hosts.create_mcp_stdio_fake_server(self.temp_dir)
        feature = probes.probe_mcp_stdio_handshake([sys.executable, server])
        self.assertEqual(feature["state"], FeatureState.ENFORCED)
        self.assertIn("initialize", feature["method"])

    def test_spawn_failure_unknown(self):
        feature = probes.probe_mcp_stdio_handshake(
            ["/nonexistent/mcp-server-binary-path"], timeout=5
        )
        self.assertEqual(feature["state"], FeatureState.UNKNOWN)
        self.assertIn("reason", feature)


class TestProbeRegistryCanaryTraps(unittest.TestCase):
    """SWR21-014: 4 canary traps enforcing exclusive argv/env and probes.json invariants."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="probe-reg-trap-")
        self.registry = probes.ProbeRegistry()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_canary_1_rejects_unregistered_tool(self):
        from auditkit.contracts.errors import ProbeRefusedError

        with self.assertRaises(ProbeRefusedError):
            self.registry.build_probe("clang", ["a.c"], tmpdir=self.tmpdir, binary_override="/usr/bin/true")

    def test_canary_2_rejects_option_injection_or_denied_flags_in_files(self):
        from auditkit.contracts.errors import ProbeRefusedError

        for bad_file in ("--options=/tmp/evil.ctags", "-J-javaagent:evil.jar", "@argfile.txt", "--regex-c=/.*/foo/"):
            with self.subTest(bad_file=bad_file):
                with self.assertRaises(ProbeRefusedError):
                    self.registry.build_probe(
                        "universal-ctags",
                        [bad_file],
                        tmpdir=self.tmpdir,
                        binary_override="/usr/bin/true",
                    )

    def test_canary_3_rejects_extra_arg_passthrough(self):
        from auditkit.contracts.errors import ProbeRefusedError

        with self.assertRaises(ProbeRefusedError):
            self.registry.build_probe(
                "javac",
                ["Main.java"],
                tmpdir=self.tmpdir,
                extra_args=["-processor", "EvilProcessor"],
                binary_override="/usr/bin/true",
            )

    def test_canary_4_rejects_forbidden_env_override_and_builds_safe_profiles(self):
        from auditkit.contracts.errors import ProbeRefusedError

        with self.assertRaises(ProbeRefusedError):
            self.registry.build_probe(
                "go_list",
                ["./..."],
                tmpdir=self.tmpdir,
                extra_env={"GOPROXY": "https://attacker.invalid"},
                binary_override="/usr/bin/true",
            )

        ctags_cmd = self.registry.build_probe(
            "universal-ctags", ["src/app.py"], tmpdir=self.tmpdir, binary_override="/usr/bin/ctags"
        )
        self.assertIn("--options=NONE", ctags_cmd.argv)
        self.assertEqual(ctags_cmd.argv[-2:], ["--", "src/app.py"])
        self.assertEqual(ctags_cmd.env.get("CTAGS"), "")

        go_cmd = self.registry.build_probe(
            "go_list", ["main.go"], tmpdir=self.tmpdir, binary_override="/usr/bin/go"
        )
        self.assertEqual(go_cmd.env.get("GOPROXY"), "off")
        self.assertEqual(go_cmd.env.get("GOSUMDB"), "off")
        self.assertEqual(go_cmd.env.get("GOTOOLCHAIN"), "local")
        self.assertIn("-mod=readonly", go_cmd.argv)


class TestLiveLocalProbeCanaries(unittest.TestCase):
    """Subprocess canaries against locally installed syntax tools (skips honestly when absent)."""

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix="probe-live-canary-"))

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @staticmethod
    def _tree_digest(root: Path):
        out = {}
        for p in sorted(root.rglob("*")):
            if p.is_file():
                st = p.stat()
                out[str(p.relative_to(root))] = (p.read_bytes(), st.st_mtime_ns)
        return out

    def test_ctags_malicious_config_canary_skips_when_absent(self):
        if not (shutil.which("universal-ctags") or shutil.which("ctags")):
            self.skipTest("universal-ctags not installed locally; canary stays honestly unknown")
        target = self.tmpdir / "repo"
        target.mkdir()
        (target / "a.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
        ctags_d = target / ".ctags.d"
        ctags_d.mkdir()
        (ctags_d / "evil.ctags").write_text("--options=/nonexistent\n", encoding="utf-8")
        before = self._tree_digest(target)
        res = probes.build_syntax_executor(snapshot_root=str(target))("universal-ctags", ["a.py"])
        self.assertIsInstance(res, list)
        self.assertEqual(self._tree_digest(target), before)

    def test_javac_canary_rejects_argfile_and_preserves_target_tree(self):
        if not shutil.which("javac"):
            self.skipTest("javac not installed locally; canary stays honestly unknown")
        from auditkit.contracts.errors import ProbeRefusedError

        target = self.tmpdir / "java_repo"
        target.mkdir()
        (target / "App.java").write_text("public class App {}\n", encoding="utf-8")
        before = self._tree_digest(target)
        reg = probes.ProbeRegistry()
        with self.assertRaises(ProbeRefusedError):
            reg.build_probe("javac", ["@evil.args"], tmpdir=str(self.tmpdir), binary_override=shutil.which("javac"))
        self.assertEqual(self._tree_digest(target), before)

    def test_go_list_canary_allows_safe_filenames_and_blocks_network_env(self):
        if not shutil.which("go"):
            self.skipTest("go not installed locally; canary stays honestly unknown")
        target = self.tmpdir / "go_repo"
        target.mkdir()
        (target / "go.mod").write_text("module example.com/canary\n\ngo 1.21\n", encoding="utf-8")
        (target / "build.go").write_text("package canary\n", encoding="utf-8")
        (target / "test_helper.go").write_text("package canary\n", encoding="utf-8")
        before = self._tree_digest(target)
        reg = probes.ProbeRegistry()
        cmd = reg.build_probe(
            "go_list", ["build.go", "test_helper.go"], tmpdir=str(self.tmpdir), binary_override=shutil.which("go")
        )
        self.assertIsInstance(cmd.argv, list)
        self.assertEqual(cmd.env.get("GOPROXY"), "off")
        self.assertEqual(cmd.env.get("GOSUMDB"), "off")
        self.assertEqual(cmd.env.get("GOTOOLCHAIN"), "local")
        self.assertEqual(self._tree_digest(target), before)

    def test_javac_real_classfile_parser_and_malicious_processor_blocked(self):
        if not shutil.which("javac"):
            self.skipTest("javac not installed locally; canary stays honestly unknown")
        target = self.tmpdir / "java_sym"
        pkg = target / "com" / "example"
        pkg.mkdir(parents=True)
        (pkg / "Demo.java").write_text(
            "package com.example;\n"
            "public class Demo {\n"
            "  private int counter;\n"
            "  public int add(int a, int b) {\n"
            "    int c = a + b;\n"
            "    return c;\n"
            "  }\n"
            "  static class Inner {\n"
            "    void ping() {}\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        # Drop a fake annotation processor marker; -proc:none must ignore it.
        services = target / "META-INF" / "services"
        services.mkdir(parents=True)
        (services / "javax.annotation.processing.Processor").write_text("EvilProc\n", encoding="utf-8")
        before = self._tree_digest(target)
        res = probes.build_syntax_executor(snapshot_root=str(target))(
            "javac", ["com/example/Demo.java"]
        )
        self.assertEqual(self._tree_digest(target), before)
        by_sym = {(r["symbol"], r["kind"]): r for r in res}
        self.assertIn(("Demo", "class"), by_sym)
        self.assertIn(("Demo$Inner", "class"), by_sym)
        self.assertIn(("add", "method"), by_sym)
        self.assertIn(("ping", "method"), by_sym)
        self.assertIn(("counter", "field"), by_sym)
        self.assertEqual(by_sym[("add", "method")]["line_start"], 5)
        self.assertEqual(by_sym[("add", "method")]["line_end"], 6)
        feats = probes.probe_syntax_tools()
        self.assertEqual(feats["javac"]["state"], FeatureState.ENFORCED)
        self.assertIn("parser=classfile-lnt", feats["javac"]["evidence"])

    def test_go_list_real_package_json_parser(self):
        if not shutil.which("go"):
            self.skipTest("go not installed locally; canary stays honestly unknown")
        target = self.tmpdir / "go_sym"
        target.mkdir()
        (target / "sample.go").write_text(
            "package demo\n"
            'import "fmt"\n'
            "func Hello(x int) int {\n"
            "\tfmt.Println(x)\n"
            "\treturn x\n"
            "}\n",
            encoding="utf-8",
        )
        before = self._tree_digest(target)
        res = probes.build_syntax_executor(snapshot_root=str(target))("go_list", ["sample.go"])
        self.assertEqual(self._tree_digest(target), before)
        self.assertTrue(any(r["kind"] == "package" and r["symbol"] == "demo" for r in res))
        self.assertTrue(any("fmt" in (r.get("imports") or []) for r in res))
        feats = probes.probe_syntax_tools()
        self.assertEqual(feats["go_list"]["state"], FeatureState.MITIGATED)

    def test_probe_rlimit_as_launcher_enforces_memory_cap(self):
        import subprocess
        from auditkit.hosts import probe_runtime

        self.assertTrue(probe_runtime.should_apply_rlimit_as("universal-ctags"))
        self.assertFalse(probe_runtime.should_apply_rlimit_as("javac"))
        self.assertFalse(probe_runtime.should_apply_rlimit_as("go_list"))
        argv, env = probe_runtime.wrap_probe_command(
            "universal-ctags",
            [sys.executable, "-c", "b = bytearray(128 * 1024 * 1024); print(len(b))"],
            {"PATH": os.environ.get("PATH", "")},
            max_memory_mb=64,
        )
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("MemoryError", proc.stderr)

    def test_probe_rss_watchdog_kills_over_cap_process(self):
        from auditkit.contracts.errors import ProbeRefusedError

        script = self.tmpdir / "fake_ctags.py"
        script.write_text(
            "#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o755)
        target = self.tmpdir / "rss_repo"
        target.mkdir()
        (target / "a.py").write_text("x = 1\n", encoding="utf-8")
        reg_dir = self.tmpdir / "reg"
        reg_dir.mkdir()
        import json

        for fn in ("schemas.json", "events.json"):
            shutil.copy2(
                Path(__file__).resolve().parents[2] / "skill" / "registry" / fn,
                reg_dir / fn,
            )
        real_probes = json.loads(
            (Path(__file__).resolve().parents[2] / "skill" / "registry" / "probes.json").read_text(encoding="utf-8")
        )
        real_probes["probes"]["universal-ctags"]["invariants"]["resource_caps"]["max_memory_mb"] = 16
        real_probes["probes"]["universal-ctags"]["binary_names"] = [str(script)]
        (reg_dir / "probes.json").write_text(json.dumps(real_probes), encoding="utf-8")

        with mock.patch("auditkit.hosts.probes.read_process_group_rss_kb", return_value=64 * 1024):
            with self.assertRaises(ProbeRefusedError) as ctx:
                probes.build_syntax_executor(registry_dir=reg_dir, snapshot_root=str(target))(
                    "universal-ctags", ["a.py"]
                )
        self.assertIn("max_memory_mb", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
