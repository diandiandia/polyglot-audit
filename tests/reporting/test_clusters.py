"""RUN-LESSONS D1 (2026-12-13): root-cause cluster view over confirmed findings.

Two real runs produced 288 confirmed findings over 104 distinct sinks (one
sink x17) and 80 over 41 (one x6) — readers and downstream advisory drafting
need the grouped-by-fix-location view. Pinned here:

- grouping key is EXACT sink identity (fingerprint normalized fields first,
  sink dict fallback) — pure, mechanical, reproducible (model 0);
- clusters are a READING VIEW: member ids/chains/ratings are never merged or
  removed, singletons stay ungrouped, and the honesty line (same sink is not
  proof of one defect class) is always rendered;
- only CONFIRMED findings cluster — hypotheses have no fix location yet.
"""

import unittest

from auditkit.reporting.clusters import (
    build_clusters,
    cluster_key,
    render_cluster_section,
)


def _finding(fid, sink_path, sink_symbol=None, fp=None, urgency="P1", severity="High", source_path="a.py", verdict="confirmed"):
    return {
        "finding_id": fid,
        "verdict": verdict,
        "title": f"issue {fid}",
        "sink": {"path": sink_path, "line": 10, "kind": "call", "symbol": sink_symbol},
        "source": {"path": source_path, "line": 1, "kind": "http"},
        "rating": {
            "calculated_severity": severity, "calculated_urgency": urgency,
            "final_severity": severity, "final_urgency": urgency,
        },
        "fingerprint": fp or {},
    }


class TestClusterKey(unittest.TestCase):

    def test_fingerprint_normalized_fields_win(self):
        f = _finding("F-1", "src/sink.c", "helper",
                     fp={"normalized_sink_path": "src/canon.c", "normalized_sink_symbol": "canon_fn"})
        self.assertEqual(cluster_key(f), ("src/canon.c", "canon_fn"))

    def test_sink_dict_fallback(self):
        self.assertEqual(cluster_key(_finding("F-1", "src/sink.c", "helper")), ("src/sink.c", "helper"))

    def test_missing_sink_yields_empty_key(self):
        f = _finding("F-1", "", "")
        f["sink"] = {}
        self.assertEqual(cluster_key(f), ("", ""))


class TestBuildClusters(unittest.TestCase):

    def test_groups_shared_sink_and_excludes_singletons(self):
        findings = [
            _finding("F-1", "src/sink.c", "helper"),
            _finding("F-2", "src/sink.c", "helper", source_path="b.py"),
            _finding("F-3", "src/other.c", "other_fn"),
        ]
        out = build_clusters(findings)
        self.assertEqual(out["total_confirmed"], 3)
        self.assertEqual(out["clustered_confirmed"], 2)
        self.assertEqual(out["unclustered"], 1)
        self.assertEqual(len(out["clusters"]), 1)
        c = out["clusters"][0]
        self.assertEqual(c["sink_path"], "src/sink.c")
        self.assertEqual(c["sink_symbol"], "helper")
        self.assertEqual(c["member_count"], 2)
        self.assertEqual(c["distinct_source_files"], 2)
        ids = [m["finding_id"] for m in c["members"]]
        self.assertEqual(ids, ["F-1", "F-2"])

    def test_only_confirmed_findings_cluster(self):
        findings = [
            _finding("F-1", "src/sink.c", "helper"),
            _finding("F-2", "src/sink.c", "helper", verdict="needs_validation"),
            _finding("F-3", "src/sink.c", "helper", verdict="rejected"),
        ]
        out = build_clusters(findings)
        self.assertEqual(out["total_confirmed"], 1)
        self.assertEqual(out["clusters"], [])

    def test_member_and_cluster_ordering_is_deterministic(self):
        findings = [
            _finding("F-slow", "src/a.c", "fn", urgency="P3", severity="Low"),
            _finding("F-urgent", "src/a.c", "fn", urgency="P0", severity="Critical", source_path="z.py"),
            _finding("F-mid", "src/b.c", "fn2", urgency="P2", severity="Medium"),
            _finding("F-mid2", "src/b.c", "fn2", urgency="P2", severity="Medium"),
        ]
        out = build_clusters(findings)
        # Members most-urgent first.
        self.assertEqual(
            [m["finding_id"] for m in out["clusters"][0]["members"]],
            ["F-urgent", "F-slow"],
        )
        # Clusters: most-urgent member first, then size, then path.
        self.assertEqual(
            [(c["sink_path"], c["member_count"]) for c in out["clusters"]],
            [("src/a.c", 2), ("src/b.c", 2)],
        )
        # Same input -> byte-identical view payload.
        self.assertEqual(out, build_clusters([dict(f) for f in findings]))

    def test_rollups_take_most_urgent_member(self):
        findings = [
            _finding("F-1", "src/a.c", "fn", urgency="P2", severity="Medium", source_path="a.py"),
            _finding("F-2", "src/a.c", "fn", urgency="P0", severity="Critical", source_path="a.py"),
            _finding("F-3", "src/a.c", "fn", urgency="P1", severity="High", source_path="c.py"),
        ]
        c = build_clusters(findings)["clusters"][0]
        self.assertEqual(c["max_urgency"], "P0")
        self.assertEqual(c["max_severity"], "Critical")
        self.assertEqual(c["distinct_source_files"], 2)


class TestRenderClusterSection(unittest.TestCase):

    def test_renders_members_and_honesty_line_both_languages(self):
        payload = build_clusters([
            _finding("F-1", "src/sink.c", "helper"),
            _finding("F-2", "src/sink.c", "helper", source_path="b.py"),
        ])
        for is_zh, marker in ((True, "同汇点不等于同缺陷类"), (False, "NOT proof of one defect class")):
            text = "\n".join(render_cluster_section(payload, is_zh=is_zh))
            self.assertIn(marker, text)
            self.assertIn("F-1", text)
            self.assertIn("F-2", text)
            self.assertIn("src/sink.c", text)

    def test_zero_confirmed_renders_explicit_empty_state(self):
        for is_zh in (True, False):
            text = "\n".join(render_cluster_section(build_clusters([]), is_zh=is_zh))
            self.assertIn("0", text)

    def test_all_singletons_state_zero_clusters(self):
        payload = build_clusters([_finding("F-1", "src/a.c", "fn"), _finding("F-2", "src/b.c", "fn")])
        self.assertEqual(payload["clusters"], [])
        self.assertEqual(payload["unclustered"], 2)
        text = "\n".join(render_cluster_section(payload, is_zh=False))
        self.assertIn("0 sink clusters", text)


class TestSecurityIssuesAppendix(unittest.TestCase):
    """The appendix must appear in the generated SECURITY-ISSUES.md."""

    def _base(self):
        from tests.reporting.test_reporting import ReportingTestBase

        harness = ReportingTestBase("setUp")
        harness.setUp()
        self.addCleanup(harness.tearDown)
        return harness

    def test_appendix_lists_cluster_members(self):
        h = self._base()
        findings = [
            _finding("F-CL-1", "state.py", "pickle_sink"),
            _finding("F-CL-2", "state.py", "pickle_sink", source_path="upload2.py"),
        ]
        h.generate(findings=findings)
        text = h.read("report/SECURITY-ISSUES.md")
        self.assertIn("Root-cause cluster view", text)
        self.assertIn("F-CL-1", text)
        self.assertIn("F-CL-2", text)
        self.assertIn("state.py", text)

    def test_appendix_singletons_render_explicit_zero(self):
        from tests.reporting.test_reporting import sample_findings

        h = self._base()
        h.generate(findings=sample_findings())  # one confirmed finding only
        text = h.read("report/SECURITY-ISSUES.md")
        self.assertIn("Root-cause cluster view", text)
        self.assertIn("0 sink clusters", text)


if __name__ == "__main__":
    unittest.main()
