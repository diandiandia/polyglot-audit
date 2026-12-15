"""Root-cause cluster view over confirmed findings (derived, read-only).

RUN-LESSONS D1 (2026-12-13, two real-run evidence): confirmed findings pile
up on shared fix locations — one run produced 288 confirmed findings over
104 distinct sinks (a single sink hosting 17), another 80 over 41 (a single
sink hosting 6). A reader counting report entries sees hundreds of separate
problems where the record mechanically supports far fewer distinct FIX
LOCATIONS. Downstream advisory drafting (one advisory per root cause) needs
the grouped view first.

Clustering key: EXACT sink identity — ``fingerprint.normalized_sink_path`` +
``fingerprint.normalized_sink_symbol`` when present (the dedup-canonical
form), falling back to the finding's ``sink`` dict, falling back to an empty
key (unc clustered, still listed in totals). The derivation is pure and
mechanical (model 0): no text similarity, no external calls — the same
findings set always yields the same clusters.

Honesty boundary (disclosed in every rendering): sink identity is a FIX
LOCATION proxy, not proof of one defect class — two findings on the same
sink symbol may still be different defects. A cluster is a reading aid,
never a merge: member finding ids, chains, fingerprints, and ratings are
unchanged, and single-member sinks stay ungrouped (min_members=2).

Standard library only.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md `SDR21-058`
# 设计依据: docs/design/SYSTEM_DESIGN_V2_1.md §3.4 五 (报告派生), §6.10
# 实现绑定: docs/design/SOFTWARE_DESIGN_V2_1.md §4.9 (报告生成机制)
#

from __future__ import annotations
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

# Severity/urgency ranks for deterministic rollups and ordering (lower =
# more urgent). Unknown labels sort last so a malformed label can never
# masquerade as the most urgent member.
_URGENCY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
_UNRANKED = 99


def _rank(kind: str, label: Any) -> int:
    table = _URGENCY_RANK if kind == "urgency" else _SEVERITY_RANK
    return table.get(str(label or "").strip(), _UNRANKED)


def cluster_key(finding: Dict[str, Any]) -> Tuple[str, str]:
    """Return the exact sink-identity key for one finding.

    Preference order: fingerprint normalized fields (dedup-canonical), the
    sink dict, then empty strings (such findings still count in totals but
    can never merge with anything).
    """
    fp = finding.get("fingerprint") if isinstance(finding.get("fingerprint"), dict) else {}
    path = str(fp.get("normalized_sink_path") or "").strip()
    symbol = str(fp.get("normalized_sink_symbol") or "").strip()
    if not path:
        snk = finding.get("sink") if isinstance(finding.get("sink"), dict) else {}
        path = str(snk.get("path") or "").strip()
        if not symbol:
            symbol = str(snk.get("symbol") or "").strip()
    return (path, symbol)


def _rating_of(finding: Dict[str, Any]) -> Dict[str, Any]:
    r = finding.get("rating")
    return r if isinstance(r, dict) else {}


def _member_ref(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Compact stable member reference — the cluster view links, it never
    duplicates member content (chains stay authoritative in the finding)."""
    r = _rating_of(finding)
    snk = finding.get("sink") if isinstance(finding.get("sink"), dict) else {}
    return {
        "finding_id": str(finding.get("finding_id") or ""),
        "title": str(finding.get("title") or ""),
        "severity": str(r.get("final_severity") or r.get("calculated_severity") or ""),
        "urgency": str(r.get("final_urgency") or r.get("calculated_urgency") or ""),
        "source_path": str(finding.get("source", {}).get("path") or "") if isinstance(finding.get("source"), dict) else "",
        "sink_line": snk.get("line"),
    }


def build_clusters(
    findings: List[Dict[str, Any]],
    *,
    min_members: int = 2,
) -> Dict[str, Any]:
    """Group CONFIRMED findings by exact sink identity.

    Returns a derived-view payload::

        {
          "total_confirmed": int,
          "clustered_confirmed": int,     # members actually inside clusters
          "clusters": [...],              # only groups with >= min_members
          "unclustered": int,             # confirmed findings in singleton sinks
          "grouping_basis": "exact sink identity (fingerprint normalized sink path+symbol)",
        }

    Members are ordered most-urgent first (P0 → P3, unknown last); clusters
    are ordered most-urgent member, then larger membership, then sink path —
    fully deterministic for identical input. needs_validation / rejected /
    unverified findings are never clustered (an unconfirmed hypothesis has
    no fix location worth grouping yet).
    """
    confirmed = [f for f in (findings or []) if str(f.get("verdict") or "") == "confirmed"]
    groups: "OrderedDict[Tuple[str, str], List[Dict[str, Any]]]" = OrderedDict()
    for f in confirmed:
        key = cluster_key(f)
        groups.setdefault(key, []).append(f)

    clusters: List[Dict[str, Any]] = []
    clustered = 0
    for (path, symbol), members in groups.items():
        if len(members) < min_members:
            continue
        ordered = sorted(
            members,
            key=lambda m: (
                _rank("urgency", _rating_of(m).get("final_urgency") or _rating_of(m).get("calculated_urgency")),
                _rank("severity", _rating_of(m).get("final_severity") or _rating_of(m).get("calculated_severity")),
                str(m.get("finding_id") or ""),
            ),
        )
        member_refs = [_member_ref(m) for m in ordered]
        urgencies = [ref["urgency"] for ref in member_refs if ref["urgency"]]
        severities = [ref["severity"] for ref in member_refs if ref["severity"]]
        clusters.append({
            "sink_path": path or "(unknown path)",
            "sink_symbol": symbol or "(unknown symbol)",
            "member_count": len(member_refs),
            "members": member_refs,
            "max_urgency": min(urgencies, key=lambda u: _rank("urgency", u)) if urgencies else "",
            "max_severity": min(severities, key=lambda s: _rank("severity", s)) if severities else "",
            "distinct_source_files": len({
                ref["source_path"] for ref in member_refs if ref["source_path"]
            }),
        })
        clustered += len(member_refs)

    clusters.sort(
        key=lambda c: (
            _rank("urgency", c["max_urgency"]),
            -c["member_count"],
            c["sink_path"],
            c["sink_symbol"],
        )
    )
    return {
        "total_confirmed": len(confirmed),
        "clustered_confirmed": clustered,
        "clusters": clusters,
        "unclustered": len(confirmed) - clustered,
        "grouping_basis": "exact sink identity (fingerprint normalized sink path+symbol)",
    }


def render_cluster_section(payload: Dict[str, Any], *, is_zh: bool = True) -> List[str]:
    """Render the SECURITY-ISSUES appendix section for the cluster view.

    Never raises on empty input: zero confirmed findings renders an explicit
    empty state. The honesty boundary line is ALWAYS present (sink identity
    is a fix-location proxy, not a defect-class proof).
    """
    total = int(payload.get("total_confirmed") or 0)
    clusters = list(payload.get("clusters") or [])
    unclustered = int(payload.get("unclustered") or 0)
    if is_zh:
        title = "## 附：同根因聚类视图（按汇点恒等）"
        empty = "confirmed 发现为 0，无可聚类项。"
        basis = (
            "聚类键=汇点精确恒等（指纹归一化 sink path+symbol），纯机械派生、可复算；"
            "**同汇点不等于同缺陷类**——成员发现与链条仍是权威内容，聚类仅为阅读视图，"
            "成员条目未做任何合并或删除。"
        )
        col = ("| # | 汇点 | 成员数 | 最高严重度/紧迫度 | 来源文件数 | 成员 ID |")
        stats = (
            f"- confirmed 合计 **{total}**；聚入 {len(clusters)} 个汇点簇 "
            f"共 {total - unclustered} 条；单例（无同汇点同伴）{unclustered} 条保持独立条目。"
        )
    else:
        title = "## Appendix: Root-cause cluster view (by exact sink identity)"
        empty = "0 confirmed findings; nothing to cluster."
        basis = (
            "Grouping key = exact sink identity (fingerprint normalized sink "
            "path+symbol), purely mechanical and reproducible; **sharing a sink "
            "is NOT proof of one defect class** — member findings and chains "
            "remain authoritative; this is a reading view, members are never "
            "merged or removed."
        )
        col = "| # | Sink | Members | Max severity/urgency | Source files | Member IDs |"
        stats = (
            f"- Confirmed total **{total}**; {len(clusters)} sink clusters hold "
            f"{total - unclustered} findings; {unclustered} singleton(s) stay as "
            "individual entries."
        )

    lines = [title, "", basis, "", stats, ""]
    if not clusters:
        lines.append(empty)
        return lines
    lines.append(col)
    lines.append("|---|---|---|---|---|---|")
    for i, c in enumerate(clusters, 1):
        ids = ", ".join(ref["finding_id"] for ref in c["members"])
        sev = c["max_severity"] or "-"
        urg = c["max_urgency"] or "-"
        lines.append(
            f"| {i} | `{c['sink_path']}`:{c['sink_symbol']} | {c['member_count']} "
            f"| {sev}/{urg} | {c['distinct_source_files']} | {ids} |"
        )
    return lines
