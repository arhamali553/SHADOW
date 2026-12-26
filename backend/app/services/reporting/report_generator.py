"""Report generation engine for SHADOW.

Generates reports in PDF, HTML, CSV, and JSON formats from vulnerability
assessment data. All data comes from actual assessment records - no fake
findings or data are generated.
"""

import csv
import io
import json
import logging
import os
import threading
from datetime import datetime, timezone
from urllib.parse import quote

from app.core.config import settings
from app.crud.reporting import (
    COLLECTION_REPORTS,
    create_report,
    get_reports_by_owner,
    update_report,
)
from app.crud.vulnerability import get_vulnerabilities_by_owner
from app.models.reporting import (
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.services.reporting.template_engine import ReportTemplateEngine

logger = logging.getLogger(__name__)

# In-memory registry of running report generation tasks
_generation_tasks: dict[str, dict] = {}
_generation_lock = threading.Lock()


def _safe_csv_cell(value: object) -> str:
    """Neutralize CSV formula injection prefixes (=, +, -, @, tab, CR)."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


class ReportGenerator:
    """Generates security assessment reports in multiple formats."""

    def __init__(self) -> None:
        self.template_engine = ReportTemplateEngine()
        self.storage_path = settings.report_storage_path
        os.makedirs(self.storage_path, exist_ok=True)

    def create_report_request(
        self,
        title: str,
        report_type: ReportType,
        report_format: ReportFormat,
        owner_id: str,
        target: str | None = None,
        include_evidence: bool = True,
        include_remediation: bool = True,
        date_range_days: int | None = 30,
    ) -> dict:
        """Create a new report request and return its metadata.

        The actual report generation happens asynchronously in the background.
        """
        report_data = {
            "title": title,
            "report_type": report_type.value,
            "report_format": report_format.value,
            "target": target,
            "description": f"Security assessment report for {target or 'all targets'}",
            "owner_id": owner_id,
            "status": ReportStatus.PENDING.value,
            "file_path": None,
            "file_size": None,
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
            "completed_at": None,
            "error_message": None,
            "vulnerability_count": 0,
            "findings_by_severity": {},
        }

        inserted_id = create_report(report_data)
        report_data["id"] = str(inserted_id)

        # Start background generation
        with _generation_lock:
            _generation_tasks[str(inserted_id)] = {
                "status": "pending",
                "thread": None,
            }

        thread = threading.Thread(
            target=self._generate_report_background,
            args=(str(inserted_id), title, report_type, report_format, owner_id,
                  target, include_evidence, include_remediation, date_range_days),
            daemon=True,
        )
        with _generation_lock:
            _generation_tasks[str(inserted_id)]["thread"] = thread
        thread.start()

        return {
            "id": str(inserted_id),
            "title": title,
            "report_type": report_type.value,
            "report_format": report_format.value,
            "target": target,
            "owner_id": owner_id,
            "status": ReportStatus.PENDING.value,
            "created_at": report_data["created_at"],
            "vulnerability_count": 0,
            "findings_by_severity": {},
        }

    def get_report(self, report_id: str, owner_id: str) -> dict | None:
        """Get a report if owned by the user."""
        from app.crud.reporting import get_report

        report = get_report(report_id)
        if report is None:
            return None
        if report.get("owner_id") != owner_id:
            return None
        return self._report_to_dict(report)

    def list_reports(self, owner_id: str) -> list[dict]:
        """List all reports owned by a user."""
        from app.crud.reporting import get_reports_by_owner

        reports = get_reports_by_owner(owner_id)
        return [self._report_to_dict(r) for r in reports]

    def delete_report(self, report_id: str, owner_id: str) -> bool:
        """Delete a report if owned by the user."""
        from app.crud.reporting import get_report, delete_report

        report = get_report(report_id)
        if report is None:
            return False
        if report.get("owner_id") != owner_id:
            return False

        # Delete the actual file if it exists
        file_path = report.get("file_path")
        if file_path and os.path.exists(file_path):
            try:
                os.remove(file_path)
            except OSError:
                pass

        return delete_report(report_id)

    def download_report(self, report_id: str, owner_id: str) -> tuple[bytes, str, str] | None:
        """Download a generated report file.

        Returns:
            Tuple of (file_content, filename, content_type) or None if not found.
        """
        from app.crud.reporting import get_report

        report = get_report(report_id)
        if report is None:
            return None
        if report.get("owner_id") != owner_id:
            return None

        file_path = report.get("file_path")
        if not file_path or not os.path.exists(file_path):
            return None

        try:
            with open(file_path, "rb") as f:
                content = f.read()
        except OSError:
            return None

        report_format = report.get("report_format", "pdf")
        filename = f"shadow_report_{report_id}.{report_format}"

        content_types = {
            "pdf": "application/pdf",
            "html": "text/html",
            "csv": "text/csv",
            "json": "application/json",
        }

        return content, filename, content_types.get(report_format, "application/octet-stream")

    def _generate_report_background(
        self,
        report_id: str,
        title: str,
        report_type: ReportType,
        report_format: ReportFormat,
        owner_id: str,
        target: str | None,
        include_evidence: bool,
        include_remediation: bool,
        date_range_days: int | None,
    ) -> None:
        """Execute report generation in a background thread."""
        try:
            # Update status to generating
            from app.crud.reporting import update_report
            update_report(report_id, {"status": ReportStatus.GENERATING.value})

            # Gather vulnerability data
            vulnerabilities = self._gather_vulnerability_data(
                owner_id, target, date_range_days
            )

            # Generate content based on format
            if report_format == ReportFormat.JSON:
                content = self._generate_json_report(
                    report_id, title, report_type, owner_id, target,
                    vulnerabilities, include_evidence, include_remediation
                )
                file_ext = "json"
            elif report_format == ReportFormat.CSV:
                content = self._generate_csv_report(
                    report_id, title, report_type, owner_id, target,
                    vulnerabilities, include_evidence
                )
                file_ext = "csv"
            elif report_format == ReportFormat.HTML:
                content = self._generate_html_report(
                    report_id, title, report_type, owner_id, target,
                    vulnerabilities, include_evidence, include_remediation
                )
                file_ext = "html"
            else:  # PDF - generate HTML content saved as .pdf
                content = self._generate_html_report(
                    report_id, title, report_type, owner_id, target,
                    vulnerabilities, include_evidence, include_remediation
                )
                file_ext = "pdf"

            # Save file
            filename = f"shadow_report_{report_id}.{file_ext}"
            file_path = os.path.join(self.storage_path, filename)
            with open(file_path, "wb") as f:
                f.write(content)

            file_size = len(content)

            # Find severity counts
            severity_counts = {}
            for v in vulnerabilities:
                sev = v.get("severity", "info")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            # Update report record as completed
            update_report(report_id, {
                "status": ReportStatus.COMPLETED.value,
                "file_path": file_path,
                "file_size": file_size,
                "completed_at": datetime.now(timezone.utc),
                "vulnerability_count": len(vulnerabilities),
                "findings_by_severity": severity_counts,
            })

            logger.info(
                "Report %s generated successfully: %s (%d bytes)",
                report_id, filename, file_size
            )

        except Exception as exc:  # noqa: BLE001
            logger.error("Report generation failed for %s: %s", report_id, exc)
            update_report(report_id, {
                "status": ReportStatus.FAILED.value,
                "error_message": str(exc),
            })
        finally:
            with _generation_lock:
                _generation_tasks.pop(report_id, None)

    def _gather_vulnerability_data(
        self,
        owner_id: str,
        target: str | None,
        date_range_days: int | None,
    ) -> list[dict]:
        """Gather vulnerability data for report generation."""
        from app.crud.reporting import get_vulnerabilities_for_analytics

        vulnerabilities = get_vulnerabilities_for_analytics(
            owner_id, days=date_range_days
        )

        # Filter by target if specified
        if target:
            vulnerabilities = [
                v for v in vulnerabilities
                if v.get("target", "").lower() == target.lower()
            ]

        return vulnerabilities

    def _generate_json_report(
        self,
        report_id: str,
        title: str,
        report_type: ReportType,
        owner_id: str,
        target: str | None,
        vulnerabilities: list[dict],
        include_evidence: bool,
        include_remediation: bool,
    ) -> bytes:
        """Generate a JSON report."""
        report_data = {
            "report_id": report_id,
            "title": title,
            "report_type": report_type.value,
            "target": target,
            "owner_id": owner_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "platform": "SHADOW Security Assessment Platform",
            "total_findings": len(vulnerabilities),
            "findings": [],
        }

        for v in vulnerabilities:
            finding = {
                "title": v.get("title", ""),
                "description": v.get("description", ""),
                "severity": v.get("severity", ""),
                "confidence": v.get("confidence", ""),
                "cvss_score": v.get("cvss_score"),
                "cvss_vector": v.get("cvss_vector"),
                "owasp_category": v.get("owasp_category"),
                "cwe_id": v.get("cwe_id"),
                "remediation": v.get("remediation", ""),
                "status": v.get("status", ""),
                "target": v.get("target", ""),
                "source_module": v.get("source_module", ""),
                "created_at": str(v.get("created_at", "")),
            }
            if include_evidence:
                finding["evidence"] = v.get("evidence", "")
            if not include_remediation:
                finding.pop("remediation", None)
            report_data["findings"].append(finding)

        return json.dumps(report_data, indent=2, default=str).encode("utf-8")

    def _generate_csv_report(
        self,
        report_id: str,
        title: str,
        report_type: ReportType,
        owner_id: str,
        target: str | None,
        vulnerabilities: list[dict],
        include_evidence: bool,
    ) -> bytes:
        """Generate a CSV report."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow([
            "Report ID", _safe_csv_cell(report_id),
            "Title", _safe_csv_cell(title),
            "Generated", datetime.now(timezone.utc).isoformat(),
        ])
        writer.writerow([])

        # Vulnerability findings header
        headers = [
            "ID", "Title", "Severity", "Confidence", "CVSS Score",
            "CWE ID", "OWASP Category", "Status", "Target", "Source Module",
            "Created At",
        ]
        if include_evidence:
            headers.append("Evidence")
        if True:  # remediation always included in CSV
            headers.append("Remediation")
        writer.writerow(headers)

        # Data rows
        for i, v in enumerate(vulnerabilities, 1):
            row = [
                i,
                v.get("title", ""),
                v.get("severity", ""),
                v.get("confidence", ""),
                v.get("cvss_score", ""),
                v.get("cwe_id", ""),
                v.get("owasp_category", ""),
                v.get("status", ""),
                v.get("target", ""),
                v.get("source_module", ""),
                str(v.get("created_at", "")),
            ]
            if include_evidence:
                row.append(v.get("evidence", ""))
            row.append(v.get("remediation", ""))
            writer.writerow([_safe_csv_cell(cell) for cell in row])

        return output.getvalue().encode("utf-8")

    def _generate_html_report(
        self,
        report_id: str,
        title: str,
        report_type: ReportType,
        owner_id: str,
        target: str | None,
        vulnerabilities: list[dict],
        include_evidence: bool,
        include_remediation: bool,
    ) -> bytes:
        """Generate an HTML report."""
        # Apply redaction to evidence if needed
        if not include_evidence:
            for v in vulnerabilities:
                v["evidence"] = "[Evidence redacted]"

        html = self.template_engine.generate_report_html(
            {
                "id": report_id,
                "title": title,
                "report_type": report_type.value,
                "report_format": "html",
                "target": target,
                "owner_id": owner_id,
            },
            vulnerabilities,
        )
        return html.encode("utf-8")

    def _report_to_dict(self, doc: dict) -> dict:
        """Convert a MongoDB document to a report dictionary."""
        return {
            "id": str(doc.get("_id", doc.get("id", ""))),
            "title": doc.get("title", ""),
            "report_type": doc.get("report_type", ""),
            "report_format": doc.get("report_format", ""),
            "target": doc.get("target", ""),
            "owner_id": doc.get("owner_id", ""),
            "status": doc.get("status", "pending"),
            "file_path": doc.get("file_path"),
            "file_size": doc.get("file_size"),
            "created_at": doc.get("created_at"),
            "updated_at": doc.get("updated_at"),
            "completed_at": doc.get("completed_at"),
            "error_message": doc.get("error_message"),
            "vulnerability_count": doc.get("vulnerability_count", 0),
            "findings_by_severity": doc.get("findings_by_severity", {}),
        }


report_generator = ReportGenerator()
