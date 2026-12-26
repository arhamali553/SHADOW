"""Transparent risk classification and summary scoring."""

from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 1,
    "info": 0,
}


class RiskClassifier:
    """Summarizes findings without fabricating CVSS scores or security guarantees."""

    def classify_summary(
        self,
        findings: list[dict[str, Any]],
        coverage_areas: list[str] | None = None,
    ) -> dict[str, Any]:
        counts = {level: 0 for level in SEVERITY_ORDER}
        confirmed = 0
        unconfirmed = 0

        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            if sev == "informational":
                sev = "info"
            if sev not in counts:
                sev = "info"
            counts[sev] += 1

            conf = str(f.get("confidence", "medium")).lower()
            if conf == "high":
                confirmed += 1
            else:
                unconfirmed += 1

        total = len(findings)
        weighted = sum(counts[k] * SEVERITY_WEIGHTS[k] for k in SEVERITY_ORDER)

        if counts["critical"] > 0:
            overall = "critical"
        elif counts["high"] > 0:
            overall = "high"
        elif counts["medium"] > 0:
            overall = "medium"
        elif counts["low"] > 0:
            overall = "low"
        else:
            overall = "informational"

        warnings: list[str] = []
        if not coverage_areas:
            warnings.append("No analysis coverage areas were supplied.")
        if total == 0:
            warnings.append(
                "Zero findings does not guarantee security; only supplied offline data was evaluated."
            )

        return {
            "overall_risk": overall,
            "severity_distribution": counts,
            "total_findings": total,
            "weighted_risk_index": weighted,
            "confirmed_observations": confirmed,
            "unconfirmed_observations": unconfirmed,
            "coverage_areas": coverage_areas or [],
            "insufficient_data_warnings": warnings,
        }


risk_classifier = RiskClassifier()
