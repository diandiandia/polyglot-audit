"""Rating calculation matrix and bounded adjustment logic.

Implements DSR-028 / SD-05 / IFC-02:
- 4x4 matrix mapping (Impact 1-4 x Exploitability 1-4) to Severity (Critical, High, Medium, Low, Info).
- Urgency mapping (P0, P1, P2, P3).
- Manual adjustment: bounded to strictly +/- 1 grade, requiring operator and reason.
- Recalculates final urgency upon adjustment.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-011  定级矩阵与受约束人工调整（最多一档、留理由）；待验证项仅给验证优先级
#   绑定实现: DSR-028
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
import copy
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import InvalidInputError, SnapshotDriftError
from auditkit.contracts.semantic_validator import (
    SEVERITY_ORDER,
    calculate_severity,
    calculate_urgency,
    calculate_validation_priority,
)


class RatingEngine:
    """Computes and adjusts security finding ratings.

    Requirements: SWR-011(定级唯一权威) / DSR-028(矩阵与调整)
    """

    @staticmethod
    def compute_rating(
        impact: int,
        exploitability: int,
        impact_why: str,
        exploitability_why: str,
        adjustment: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Compute rating dictionary adhering strictly to IFC-02 / DSR-028.

        Requirements: SWR-011(缺理由拒级,受控调整) / DSR-028(穷举矩阵,两端越界,紧迫度重算)
        """
        if not (1 <= impact <= 4):
            raise InvalidInputError(f"Impact must be in 1..4, got {impact}")
        if not (1 <= exploitability <= 4):
            raise InvalidInputError(f"Exploitability must be in 1..4, got {exploitability}")
        if not impact_why:
            raise InvalidInputError("impact_why is required")
        if not exploitability_why:
            raise InvalidInputError("exploitability_why is required")

        calc_sev = calculate_severity(impact, exploitability)
        calc_urg = calculate_urgency(calc_sev, exploitability)

        final_sev = calc_sev
        final_urg = calc_urg

        if adjustment is not None:
            # An explicitly supplied adjustment (even an empty object) is a
            # declared operator action: it must carry operator, reason and a
            # valid direction — silently ignoring it would fabricate an
            # unadjusted grade (SR-011).
            if not isinstance(adjustment, dict):
                raise InvalidInputError("adjustment must be an object when present")
            operator = adjustment.get("operator")
            reason = adjustment.get("reason")
            direction = adjustment.get("direction")

            if not operator or not reason:
                raise InvalidInputError("Manual adjustment requires operator and reason")

            idx = SEVERITY_ORDER.index(calc_sev)
            if direction == "up":
                if idx < len(SEVERITY_ORDER) - 1:
                    final_sev = SEVERITY_ORDER[idx + 1]
                else:
                    raise InvalidInputError("Cannot adjust Critical severity upwards")
            elif direction == "down":
                if idx > 0:
                    final_sev = SEVERITY_ORDER[idx - 1]
                else:
                    raise InvalidInputError("Cannot adjust Info severity downwards")
            else:
                raise InvalidInputError(f"Invalid adjustment direction: {direction}")

            # Recompute urgency from final severity
            final_urg = calculate_urgency(final_sev, exploitability)

        return {
            "schema_version": "2.1",
            "impact": impact,
            "exploitability": exploitability,
            "factor_reasons": {
                "impact_why": impact_why,
                "exploitability_why": exploitability_why,
            },
            "calculated_severity": calc_sev,
            "calculated_urgency": calc_urg,
            "final_severity": final_sev,
            "final_urgency": final_urg,
            **({"adjustment": adjustment} if adjustment is not None else {}),
        }

    @classmethod
    def apply(
        cls,
        finding: Dict[str, Any],
        *,
        impact: Optional[int] = None,
        exploitability: Optional[int] = None,
        impact_why: Optional[str] = None,
        exploitability_why: Optional[str] = None,
        adjustment: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Apply I(1..4)xX(1..4) rating & bounded +/-1 adjustment to a finding (`SD §4.7`, `SWR21-020`)."""
        if not isinstance(finding, dict):
            raise InvalidInputError("finding must be a dict")
        existing = finding.get("rating") or {}
        reasons = existing.get("factor_reasons") if isinstance(existing.get("factor_reasons"), dict) else {}
        eff_impact = int(impact if impact is not None else existing.get("impact") or 0)
        eff_expl = int(exploitability if exploitability is not None else existing.get("exploitability") or 0)
        eff_i_why = (impact_why if impact_why is not None else reasons.get("impact_why") or "").strip()
        eff_x_why = (exploitability_why if exploitability_why is not None else reasons.get("exploitability_why") or "").strip()
        eff_adj = adjustment if adjustment is not None else existing.get("adjustment")
        computed = cls.compute_rating(
            eff_impact,
            eff_expl,
            eff_i_why,
            eff_x_why,
            adjustment=eff_adj,
        )
        updated = copy.deepcopy(finding)
        verdict = str(updated.get("verdict") or "")
        if verdict in ("needs_validation", "unverified"):
            computed.pop("calculated_urgency", None)
            computed.pop("final_urgency", None)
            computed["validation_priority"] = calculate_validation_priority(eff_impact, eff_expl)
        updated["rating"] = computed
        return updated

    @staticmethod
    def link_prior_run_chains(
        records: List[Dict[str, Any]],
        prior_chain_export: Dict[str, Any],
        *,
        current_snapshot_id: str,
    ) -> List[Dict[str, Any]]:
        """Carry forward prior `chain-export.json` items strictly on identical `snapshot_id` (`SWR21-020`)."""
        if not isinstance(prior_chain_export, dict):
            raise InvalidInputError("prior_chain_export must be a dict")
        prior_snap = str(prior_chain_export.get("snapshot_id") or "")
        if not prior_snap or prior_snap != str(current_snapshot_id or ""):
            raise SnapshotDriftError(
                f"--link-prior-run rejected: prior snapshot '{prior_snap}' != current snapshot '{current_snapshot_id}'"
            )
        prior_run_id = str(prior_chain_export.get("run_id") or "prior-run")
        prior_items = list(prior_chain_export.get("chains") or prior_chain_export.get("findings") or [])
        prior_by_fp = {
            str((item.get("fingerprint") or {}).get("digest") or item.get("fingerprint") or ""): item
            for item in prior_items
            if isinstance(item, dict)
        }
        linked: List[Dict[str, Any]] = []
        for rec in records:
            item = copy.deepcopy(rec)
            fp_raw = item.get("fingerprint")
            fp_digest = fp_raw.get("digest", "") if isinstance(fp_raw, dict) else str(fp_raw or "")
            if fp_digest and fp_digest in prior_by_fp:
                item.setdefault("provenance", {})["prior_run_ref"] = f"{prior_run_id}:{prior_snap}"
                # Prior-run carry-forward is a hypothesis only (E1 until re-verified).
                item["evidence_level"] = "E1"
                if item.get("verdict") == "confirmed":
                    item["verdict"] = "needs_validation"
            linked.append(item)
        return linked


Rating = RatingEngine
