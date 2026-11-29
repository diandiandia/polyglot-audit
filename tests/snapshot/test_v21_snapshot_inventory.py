"""V2.1 snapshot isolation, shared mounts, 3-tier syntax frontends, and planning tests (SWR21-006..009)."""

import errno
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.contracts.errors import FsUnsupportedError, PathEscapeError, SnapshotDriftError
from auditkit.contracts.schema_validator import load_schema, validate
from auditkit.inventory.languages import LanguageResolver
from auditkit.inventory.reconcile import reconcile
from auditkit.inventory.rules import ExclusionRules
from auditkit.inventory.signals import AstPythonSyntaxProvider, SignalScanner, ToolAssistedSyntaxProvider, scan_snapshot_files
from auditkit.inventory.slicer import MIN_BATCH_TOKENS, plan_run
from auditkit.snapshot.collector import Collector, SnapshotCollector, count_lines
from auditkit.snapshot.manifest import Manifest
from auditkit.snapshot.paths import ensure_local_posix_fs, validate_three_roots


class TestV21SnapshotIsolationAndSharing(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-snp-"))
        self.target = self.tmp / "target"
        self.skill = self.tmp / "skill"
        self.run1 = self.tmp / "run1"
        self.run2 = self.tmp / "run2"
        self.target.mkdir()
        self.skill.mkdir()
        self.run1.mkdir()
        self.run2.mkdir()
        (self.target / "src").mkdir()
        (self.target / "src" / "app.py").write_text("def handle(x):\n    return eval(x)\n", encoding="utf-8")

    def tearDown(self):
        # Ensure read-only hardlinks don't block rmtree
        for p in self.tmp.rglob("*"):
            try:
                if p.is_file():
                    os.chmod(p, 0o644)
                elif p.is_dir():
                    os.chmod(p, 0o755)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_nfs_and_smb_rejected_with_fs_unsupported(self):
        mounts = self.tmp / "fake_mounts"
        mnt_dir = self.tmp / "nfs_mount"
        mnt_dir.mkdir()
        mounts.write_text(f"server:/export {mnt_dir} nfs4 rw 0 0\n", encoding="utf-8")
        with self.assertRaises(FsUnsupportedError) as ctx:
            ensure_local_posix_fs(mnt_dir, mounts_file=mounts)
        self.assertEqual(ctx.exception.exit_code, 5)

        with self.assertRaises(PathEscapeError):
            validate_three_roots(str(self.target), str(self.skill), str(self.target / "nested_run"))

    def test_mount_shared_unprivileged_hardlink_survives_prior_delete_and_privileged_blocks_hardlink(self):
        collector = Collector()
        rules = ExclusionRules()
        m1 = collector.freeze(self.target, {}, self.run1 / "snapshot", is_excluded_fn=rules.evaluate)
        self.assertEqual(validate(m1.to_dict(), load_schema("snapshot_manifest")), [])

        # Privileged UID (euid=0) must refuse hardlink and fall back to copy on auto
        with self.assertRaises(PathEscapeError):
            collector.mount_shared(self.run1, self.run2, mode="hardlink", euid_override=0)

        run2_copy = self.tmp / "run2_copy"
        run2_copy.mkdir()
        m_copy = collector.mount_shared(self.run1, run2_copy, mode="auto", euid_override=0, reflink_fn=lambda s, d: False)
        self.assertEqual(m_copy.mount_info["mode"], "copy")

        # Unprivileged UID (euid=1000) allows hardlink after clearing write bits; deleting run1 keeps run2 intact
        m2 = collector.mount_shared(self.run1, self.run2, mode="hardlink", euid_override=1000)
        self.assertEqual(m2.mount_info["mode"], "hardlink")
        self.assertTrue(m2.mount_info["readonly_verified"])

        shutil.rmtree(self.run1, ignore_errors=True)
        m2.verify(self.run2 / "snapshot")

        # Side-write tampering into run2 snapshot triggers SnapshotDriftError on verify()
        target_snap_file = self.run2 / "snapshot" / "src" / "app.py"
        os.chmod(target_snap_file, 0o644)
        target_snap_file.write_text("tampered = 1\n", encoding="utf-8")
        with self.assertRaises(SnapshotDriftError):
            m2.verify(self.run2 / "snapshot")

    def test_enospc_aborts_cleanly_and_cleans_temp_dir(self):
        collector = SnapshotCollector(self.target, self.run1 / "snapshot")
        with mock.patch.object(
            SnapshotCollector,
            "_stream_copy_and_hash",
            side_effect=OSError(errno.ENOSPC, "No space left on device"),
        ):
            with self.assertRaises(SnapshotDriftError):
                collector.collect()
        self.assertFalse((self.run1 / "snapshot.tmp").exists())
        self.assertFalse((self.run1 / "snapshot").exists())

    def test_hygiene_exclusions_beat_explicit_include_and_streaming_crlf_matches(self):
        (self.target / ".git").mkdir()
        (self.target / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (self.target / "crlf.py").write_bytes(b"a = 1\r\nb = 2\r\n")
        (self.target / "empty.py").write_bytes(b"")
        (self.target / "raw_blob.dat").write_bytes(b"\x00\xff\xfeBIN\x00")

        rules = ExclusionRules(user_includes=[".git/**", "*"])
        collector = SnapshotCollector(self.target, self.run1 / "snapshot", is_excluded_fn=rules.evaluate_with_rule)
        m = collector.collect()
        paths = {f["path"]: f for f in m.files}
        self.assertNotIn(".git/HEAD", paths)
        self.assertEqual(paths["crlf.py"]["line_count"], 2)
        self.assertEqual(paths["empty.py"]["line_count"], 0)
        self.assertEqual(count_lines(b"a\r\nb\r\n")[0], 2)
        # Binary without excluded ext inventoried ONLY (not scanned by signals or turned into unit)
        self.assertTrue(paths["raw_blob.dat"]["is_binary"])
        scan_out = scan_snapshot_files(SignalScanner(), m.files, self.run1 / "snapshot")
        self.assertEqual(scan_out["file_signals"]["raw_blob.dat"], [])


class TestV21InventoryAndPlanning(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-inv-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_language_resolver_and_three_tier_syntax_index(self):
        snap = self.tmp / "snap"
        snap.mkdir()
        (snap / "main.py").write_text("def foo():\n    return bar()\n", encoding="utf-8")
        (snap / "lib.py").write_text("def bar():\n    return 1\n", encoding="utf-8")
        (snap / "service.kt").write_text("fun greet() = 1\n", encoding="utf-8")
        (snap / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (snap / "fast.cpp").write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")

        manifest = {
            "snapshot_id": "snp-test",
            "root_hash": "a" * 64,
            "files": [
                {"path": "main.py", "sha256": "1" * 64, "bytes": 40, "line_count": 2, "encoding": "utf-8", "component": "core", "language": "python"},
                {"path": "lib.py", "sha256": "2" * 64, "bytes": 40, "line_count": 2, "encoding": "utf-8", "component": "core", "language": "python"},
                {"path": "service.kt", "sha256": "3" * 64, "bytes": 40, "line_count": 1, "encoding": "utf-8", "component": "core", "language": "kotlin"},
                {"path": "app.ts", "sha256": "4" * 64, "bytes": 40, "line_count": 1, "encoding": "utf-8", "component": "web", "language": "typescript"},
                {"path": "fast.cpp", "sha256": "5" * 64, "bytes": 40, "line_count": 1, "encoding": "utf-8", "component": "native", "language": "cpp"},
            ],
            "excluded": [],
            "denominators": {"snapshot_total": 5, "plan_scoped_total": 5},
        }

        plat = LanguageResolver().resolve(manifest, snapshot_root=snap)
        self.assertEqual(plat["languages"]["typescript"]["platform_base"], "javascript")
        self.assertEqual(plat["languages"]["kotlin"]["platform_base"], "platform_unknown")
        self.assertEqual(plat["languages"]["cpp"]["base_languages"], [])

        # AST exact provider builds call graph edge main.py -> lib.py
        ast_prov = AstPythonSyntaxProvider(snap)
        ast_units = ast_prov.units(manifest)
        self.assertEqual(ast_units[0]["fidelity"], "ast_exact")
        self.assertIn("lib.py", ast_prov.neighborhoods().neighbors("main.py"))

        # Tool assisted degrades honestly to heuristic_regex on failure
        tool_prov = ToolAssistedSyntaxProvider(
            snap,
            probe_caps={"universal-ctags": {"state": "enforced"}},
            tool_executor=lambda tool, paths: (_ for _ in ()).throw(RuntimeError("ctags crashed")),
            languages={"typescript"},
        )
        res = tool_prov.units(manifest)
        self.assertEqual(res[0]["fidelity"], "heuristic_regex")
        self.assertIn("fallback_reason", res[0])

    def test_plan_run_sweet_spot_coalescing_tiered_and_reconcile(self):
        snap = self.tmp / "snap2"
        snap.mkdir()
        # Generate fragmented tiny files adding up >= 20k tokens + one T3 group >= 20k tokens
        files = []
        for idx in range(6):
            p = f"comp_{idx % 2}/mod_{idx}.py"
            fp = snap / p
            fp.parent.mkdir(parents=True, exist_ok=True)
            content = "\n".join(f"def fn_{idx}_{j}(request): return eval(request.args['k'])" for j in range(250)) + "\n"
            fp.write_text(content, encoding="utf-8")
            files.append({
                "path": p,
                "sha256": f"{idx}" * 64,
                "bytes": len(content.encode()),
                "line_count": 250,
                "encoding": "utf-8",
                "component": f"c{idx % 2}",
                "language": "python",
            })

        manifest = Manifest("snp-frag", files, [])
        plan = plan_run(manifest, probe_caps={}, knowledge=None, strategy="tiered", snapshot_root=str(snap))
        unit_schema = load_schema("unit")
        self.assertEqual(plan["context_window_status"], "unknown")
        self.assertEqual(plan["hard_cap_tokens"], 35_000)

        for u in plan["units"]:
            self.assertEqual(validate(u, unit_schema), [])
            if u["disposition"] != "inventory_only":
                self.assertGreaterEqual(u["estimated_tokens"], MIN_BATCH_TOKENS)

        # Verify continuation units excluded from original plan denominator
        cont_unit = dict(plan["units"][0], unit_id="cont:u1:1", batch_kind="continuation", parent_unit_id=plan["units"][0]["unit_id"])
        rec = reconcile(manifest, units=plan["units"] + [cont_unit])
        self.assertEqual(rec["original_unit_count"], len(plan["units"]))
        self.assertEqual(rec["continuation_unit_count"], 1)


if __name__ == "__main__":
    unittest.main()
