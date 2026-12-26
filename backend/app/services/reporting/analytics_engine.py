"""Analytics engine for SHADOW reporting.

Provides analytics data from actual assessment records stored in MongoDB:
- Vulnerability severity distribution
- Historical assessment trends
- Assessment comparison for same target
- Remediation progress tracking

All data comes from actual MongoDB records - no fake statistics.
"""

from collections import defaultdict
from datetime import datetime, timedelta

from app.core.config import settings
from app.crud.reporting import (
    get_assessments_for_analytics,
    get_vulnerabilities_for_analytics,
)


class AnalyticsEngine:
    """Analytics engine for SHADOW security assessment data."""

    def __init__(self) -> None:
        pass

    def get_summary(self, owner_id: str, days: int | None = 30) -> dict:
        """Get overall analytics summary for a user.

        Args:
            owner_id: User ID.
            days: Number of days to look back (None for all time).

        Returns:
            AnalyticsSummary-compatible dict.
        """
        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=days
        )
        assessments = get_assessments_for_analytics(
            owner_id, days=days
        )

        total_vulns = len(vulnerabilities)
        total_assessments = len(assessments)

        # Severity distribution
        severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": total_vulns}
        for v in vulnerabilities:
            sev = v.get("severity", "info")
            if sev in severity_dist:
                severity_dist[sev] += 1

        # Remediation progress
        resolved = sum(1 for v in vulnerabilities if v.get("status") == "resolved")
        open_count = sum(1 for v in vulnerabilities if v.get("status") == "open")
        under_review = sum(1 for v in vulnerabilities if v.get("status") == "under_review")
        confirmed = sum(1 for v in vulnerabilities if v.get("status") == "confirmed")
        false_positive = sum(1 for v in vulnerabilities if v.get("status") == "false_positive")

        completion_pct = 0.0
        if total_vulns > 0:
            completion_pct = round((resolved / total_vulns) * 100, 1)

        # Top targets
        target_counts = defaultdict(int)
        for v in vulnerabilities:
            target_counts[v.get("target", "unknown")] += 1
        top_targets = [
            {"target": t, "count": c}
            for t, c in sorted(target_counts.items(), key=lambda x: -x[1])[:10]
        ]

        # Recent activity (last 10 assessments)
        recent_activity = []
        for a in assessments[:10]:
            recent_activity.append({
                "id": str(a.get("_id", "")),
                "target": a.get("target_id", "unknown"),
                "status": a.get("status", "unknown"),
                "created_at": a.get("created_at"),
                "findings_count": a.get("findings_count", 0),
            })

        trend = self._build_trend_analysis(vulnerabilities, assessments)

        return {
            "total_vulnerabilities": total_vulns,
            "total_assessments": total_assessments,
            "severity_distribution": severity_dist,
            "trend_analysis": trend,
            "remediation_progress": {
                "total_vulnerabilities": total_vulns,
                "resolved": resolved,
                "in_progress": under_review + confirmed,
                "open": open_count,
                "false_positive": false_positive,
                "completion_percentage": completion_pct,
            },
            "top_targets": top_targets,
            "recent_activity": recent_activity,
        }

    def get_severity_distribution(self, owner_id: str, days: int | None = 30) -> dict:
        """Get vulnerability severity distribution.

        Returns counts and percentages for each severity level.
        """
        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=days
        )

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulnerabilities:
            sev = v.get("severity", "info")
            if sev in counts:
                counts[sev] += 1

        total = sum(counts.values())
        distribution = {}
        for sev, count in counts.items():
            pct = round((count / total) * 100, 1) if total > 0 else 0.0
            distribution[sev] = {"count": count, "percentage": pct}

        distribution["total"] = total
        return distribution

    def get_trend_analysis(
        self,
        owner_id: str,
        period: str = "weekly",
        days: int | None = 90,
    ) -> dict:
        """Get historical trend analysis for assessments.

        Args:
            owner_id: User ID.
            period: Grouping period ("daily", "weekly", "monthly").
            days: Number of days to look back.

        Returns:
            Trend analysis data with data points over time.
        """
        if days is None:
            days = 90

        cutoff = datetime.utcnow() - timedelta(days=days)
        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=days
        )
        assessments = get_assessments_for_analytics(
            owner_id, days=days
        )

        # Group by date
        vuln_by_date = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0})
        for v in vulnerabilities:
            created_at = v.get("created_at")
            if created_at:
                if isinstance(created_at, str):
                    try:
                        created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                    except (ValueError, AttributeError):
                        continue
                date_key = created_at.strftime("%Y-%m-%d")
                sev = v.get("severity", "info")
                if sev in vuln_by_date[date_key]:
                    vuln_by_date[date_key][sev] += 1
                vuln_by_date[date_key]["total"] += 1

        # Build data points
        data_points = []
        for date_key in sorted(vuln_by_date.keys()):
            dp = vuln_by_date[date_key]
            data_points.append({
                "date": date_key,
                "total": dp["total"],
                "critical": dp["critical"],
                "high": dp["high"],
                "medium": dp["medium"],
                "low": dp["low"],
                "info": dp["info"],
            })

        return {
            "period": period,
            "data_points": data_points,
            "total_assessments": len(assessments),
            "total_vulnerabilities": sum(dp["total"] for dp in data_points),
        }

    def get_comparison_data(
        self,
        owner_id: str,
        target: str,
        days: int | None = 90,
    ) -> dict:
        """Get assessment comparison data for the same target.

        Compares multiple assessments of the same target over time
        to show new, recurring, and resolved vulnerabilities.
        """
        if days is None:
            days = 90

        cutoff = datetime.utcnow() - timedelta(days=days)
        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=days
        )

        # Filter by target
        target_vulns = [
            v for v in vulnerabilities
            if v.get("target", "").lower() == target.lower()
        ]

        # Group by assessment (using target_id as proxy for assessment)
        # Since we don't have assessment_id on vulns directly in this simplified model,
        # we group by created_at date to simulate assessment sessions
        sessions = defaultdict(list)
        for v in target_vulns:
            created_at = v.get("created_at")
            if created_at:
                if isinstance(created_at, str):
                    try:
                        created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                    except (ValueError, AttributeError):
                        continue
                date_key = created_at.strftime("%Y-%m-%d")
                sessions[date_key].append(v)

        sessions_list = sorted(sessions.items())

        assessments_data = []
        prev_titles = set()

        for date_key, vulns in sessions_list:
            titles = set(v.get("title", "") for v in vulns)
            new_vulns = [v for v in vulns if v.get("title", "") not in prev_titles]
            recurring = [v for v in vulns if v.get("title", "") in prev_titles]

            assessments_data.append({
                "date": date_key,
                "total": len(vulns),
                "new": len(new_vulns),
                "recurring": len(recurring),
                "resolved": 0,  # Cannot determine resolved from current data model
                "titles": [v.get("title", "") for v in vulns],
            })
            prev_titles = titles

        total_new = sum(a["new"] for a in assessments_data)
        total_recurring = sum(a["recurring"] for a in assessments_data)

        return {
            "target": target,
            "assessments": assessments_data,
            "vulnerability_count_trend": [a["total"] for a in assessments_data],
            "new_vulnerabilities": total_new,
            "resolved_vulnerabilities": 0,
            "recurring_vulnerabilities": total_recurring,
        }

    def get_remediation_progress(self, owner_id: str, days: int | None = 30) -> dict:
        """Get remediation progress tracking data.

        Args:
            owner_id: User ID.
            days: Number of days to look back.

        Returns:
            Remediation progress statistics.
        """
        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=days
        )

        total = len(vulnerabilities)
        resolved = sum(1 for v in vulnerabilities if v.get("status") == "resolved")
        open_count = sum(1 for v in vulnerabilities if v.get("status") == "open")
        under_review = sum(1 for v in vulnerabilities if v.get("status") == "under_review")
        confirmed = sum(1 for v in vulnerabilities if v.get("status") == "confirmed")
        false_positive = sum(1 for v in vulnerabilities if v.get("status") == "false_positive")

        in_progress = under_review + confirmed
        completion_pct = round((resolved / total) * 100, 1) if total > 0 else 0.0

        return {
            "total_vulnerabilities": total,
            "resolved": resolved,
            "in_progress": in_progress,
            "open": open_count,
            "false_positive": false_positive,
            "completion_percentage": completion_pct,
        }

    def _build_trend_analysis(
        self,
        vulnerabilities: list[dict],
        assessments: list[dict],
    ) -> dict:
        """Build trend analysis from vulnerability and assessment data."""
        # Group vulnerabilities by creation date
        vuln_by_date = defaultdict(int)
        for v in vulnerabilities:
            created_at = v.get("created_at")
            if created_at:
                if isinstance(created_at, str):
                    try:
                        created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                    except (ValueError, AttributeError):
                        continue
                date_key = created_at.strftime("%Y-%m-%d")
                vuln_by_date[date_key] += 1

        data_points = []
        for date_key in sorted(vuln_by_date.keys()):
            data_points.append({
                "date": date_key,
                "count": vuln_by_date[date_key],
            })

        return {
            "period": "daily",
            "data_points": data_points,
            "total_assessments": len(assessments),
            "total_vulnerabilities": len(vulnerabilities),
        }


analytics_engine = AnalyticsEngine()
