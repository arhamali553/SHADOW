"""HTML template engine for SHADOW report generation.

Generates professional SHADOW-branded HTML reports with all required
sections: cover page, executive summary, assessment scope, target
information, methodology, vulnerability summary, detailed findings,
CVSS scores, severity classification, sanitized evidence, remediation
recommendations, and final conclusion.

All data is taken from actual assessment records - no fake data.
"""

from datetime import datetime, timezone
import html as html_lib


class ReportTemplateEngine:
    """HTML template engine for SHADOW reports."""

    def __init__(self) -> None:
        self.platform_name = "SHADOW - Security Assessment Platform"

    def generate_report_html(
        self,
        report_data: dict,
        vulnerabilities: list[dict],
        assets: list[dict] | None = None,
    ) -> str:
        """Generate a complete HTML report.

        Args:
            report_data: Report metadata dictionary.
            vulnerabilities: List of vulnerability dictionaries.
            assets: Optional list of asset dictionaries.

        Returns:
            Complete HTML document as a string.
        """
        assets = assets or []

        # Aggregate data for summary sections
        severity_counts = self._count_by_severity(vulnerabilities)
        total_findings = len(vulnerabilities)
        confirmed_count = sum(
            1 for v in vulnerabilities if v.get("status") == "confirmed"
        )
        open_count = sum(
            1 for v in vulnerabilities if v.get("status") == "open"
        )
        resolved_count = sum(
            1 for v in vulnerabilities if v.get("status") == "resolved"
        )

        # Sort vulnerabilities by severity for display
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_vulns = sorted(
            vulnerabilities,
            key=lambda v: severity_order.get(v.get("severity", "info"), 99),
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{html_lib.escape(str(report_data.get('title', 'SHADOW Security Assessment Report')))}</title>
    <style>
        @page {{
            size: A4;
            margin: 2cm;
            @bottom-center {{
                content: "SHADOW Security Assessment Report - Page " counter(page) " of " counter(pages);
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                font-size: 9pt;
                color: #666;
            }}
        }}
        * {{
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            font-size: 10pt;
            line-height: 1.6;
            color: #333;
            margin: 0;
            padding: 0;
        }}
        .cover-page {{
            text-align: center;
            padding-top: 4cm;
            page-break-after: always;
        }}
        .cover-logo {{
            font-size: 48pt;
            font-weight: bold;
            color: #00cc66;
            letter-spacing: -2px;
        }}
        .cover-title {{
            font-size: 24pt;
            color: #1a1a1a;
            margin-top: 2rem;
        }}
        .cover-subtitle {{
            font-size: 14pt;
            color: #666;
            margin-top: 0.5rem;
        }}
        .cover-info {{
            margin-top: 3rem;
            border-top: 2px solid #00cc66;
            border-bottom: 2px solid #00cc66;
            padding: 2rem 0;
        }}
        .cover-field {{
            margin: 0.5rem 0;
            font-size: 11pt;
        }}
        .cover-field-label {{
            font-weight: bold;
            color: #1a1a1a;
            min-width: 120px;
            display: inline-block;
        }}
        h1, h2, h3, h4 {{
            color: #1a1a1a;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }}
        h1 {{
            font-size: 20pt;
            border-bottom: 2px solid #00cc66;
            padding-bottom: 0.5rem;
            margin-top: 2rem;
        }}
        h2 {{
            font-size: 16pt;
            color: #00cc66;
            margin-top: 1.5rem;
        }}
        h3 {{
            font-size: 13pt;
            color: #333;
            margin-top: 1rem;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1rem 0;
            font-size: 9pt;
        }}
        th, td {{
            border: 1px solid #ddd;
            padding: 0.5rem;
            text-align: left;
        }}
        th {{
            background-color: #f4f4f4;
            font-weight: bold;
            color: #1a1a1a;
        }}
        .severity-badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 12px;
            font-size: 8pt;
            font-weight: bold;
            color: #fff;
        }}
        .sev-critical {{ background-color: #ff4444; }}
        .sev-high {{ background-color: #ff6b6b; }}
        .sev-medium {{ background-color: #ffaa00; }}
        .sev-low {{ background-color: #4da6ff; }}
        .sev-info {{ background-color: #a0a0a0; }}
        .status-badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 12px;
            font-size: 8pt;
            font-weight: bold;
            color: #fff;
        }}
        .stat-open {{ background-color: #ffaa00; }}
        .stat-confirmed {{ background-color: #ff6b6b; }}
        .stat-resolved {{ background-color: #00cc66; }}
        .stat-false_positive {{ background-color: #a0a0a0; }}
        .evidence-box {{
            background-color: #f4f4f4;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 0.75rem;
            margin: 0.5rem 0;
            font-family: 'Courier New', monospace;
            font-size: 8.5pt;
            white-space: pre-wrap;
            word-wrap: break-word;
        }}
        .finding-card {{
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 1rem;
            margin: 1rem 0;
            background-color: #fff;
        }}
        .finding-title {{
            font-size: 12pt;
            font-weight: bold;
            color: #1a1a1a;
            margin-bottom: 0.5rem;
        }}
        .finding-meta {{
            display: flex;
            gap: 1rem;
            flex-wrap: wrap;
            margin-bottom: 0.75rem;
        }}
        .finding-meta span {{
            font-size: 8.5pt;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            background-color: #f4f4f4;
        }}
        .remediation-box {{
            background-color: #e8f4e8;
            border: 1px solid #00cc66;
            border-radius: 6px;
            padding: 0.75rem;
            margin: 0.5rem 0;
        }}
        .remediation-title {{
            font-weight: bold;
            color: #006600;
            margin-bottom: 0.25rem;
        }}
        .footer {{
            margin-top: 2rem;
            border-top: 1px solid #ddd;
            padding-top: 1rem;
            font-size: 8pt;
            color: #666;
        }}
        .exec-summary {{
            background-color: #f4f4f4;
            border-left: 4px solid #00cc66;
            padding: 1rem;
            margin: 1rem 0;
        }}
        .methodology-box {{
            background-color: #e8f4ff;
            border-left: 4px solid #4da6ff;
            padding: 1rem;
            margin: 1rem 0;
        }}
    </style>
</head>
<body>
    <!-- Cover Page -->
    <div class="cover-page">
        <div class="cover-logo">▲ SHADOW</div>
        <div class="cover-title">Security Assessment Report</div>
        <div class="cover-subtitle">{html_lib.escape(str(report_data.get('title', 'Security Assessment Report')))}</div>

        <div class="cover-info">
            <div class="cover-field">
                <span class="cover-field-label">Report ID:</span>
                <span>{report_data.get('id', 'N/A')}</span>
            </div>
            <div class="cover-field">
                <span class="cover-field-label">Report Type:</span>
                <span>{report_data.get('report_type', 'comprehensive').replace('_', ' ').title()}</span>
            </div>
            <div class="cover-field">
                <span class="cover-field-label">Format:</span>
                <span>{report_data.get('report_format', 'pdf').upper()}</span>
            </div>
            <div class="cover-field">
                <span class="cover-field-label">Target:</span>
                <span>{report_data.get('target', 'N/A') or 'All authorized targets'}</span>
            </div>
            <div class="cover-field">
                <span class="cover-field-label">Generated:</span>
                <span>{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</span>
            </div>
            <div class="cover-field">
                <span class="cover-field-label">Total Findings:</span>
                <span>{total_findings}</span>
            </div>
        </div>

        <div style="margin-top: 3rem; font-size: 9pt; color: #666;">
            SHADOW - Security Assessment Platform<br>
            Confidential - For Authorized Personnel Only<br>
            This report contains sensitive security information.
        </div>
    </div>

    <!-- Executive Summary -->
    <div class="page-content">
        <h1>Executive Summary</h1>
        <div class="exec-summary">
            <p>This security assessment report presents the findings of a passive security
            assessment conducted against the target(s) identified in this document. The
            assessment was performed using automated passive analysis techniques only. No
            active exploitation, brute force, or unauthorized scanning was performed.</p>

            <table>
                <tr><th>Metric</th><th>Value</th></tr>
                <tr><td>Total Findings</td><td>{total_findings}</td></tr>
                <tr><td>Critical</td><td>{severity_counts.get('critical', 0)}</td></tr>
                <tr><td>High</td><td>{severity_counts.get('high', 0)}</td></tr>
                <tr><td>Medium</td><td>{severity_counts.get('medium', 0)}</td></tr>
                <tr><td>Low</td><td>{severity_counts.get('low', 0)}</td></tr>
                <tr><td>Informational</td><td>{severity_counts.get('info', 0)}</td></tr>
                <tr><td>Confirmed Findings</td><td>{confirmed_count}</td></tr>
                <tr><td>Open Findings</td><td>{open_count}</td></tr>
                <tr><td>Resolved Findings</td><td>{resolved_count}</td></tr>
            </table>
        </div>

        <p>The overall security posture of the assessed target(s) reflects
        <span style="font-weight: bold;">{total_findings}</span> identified finding(s)
        across multiple severity levels. Of these, <span style="font-weight: bold;
        color: #ff4444;">{severity_counts.get('critical', 0)} critical</span> and
        <span style="font-weight: bold; color: #ff6b6b;">{severity_counts.get('high', 0)} high</span>
        severity findings require immediate attention.</p>
    </div>

    <!-- Assessment Scope -->
    <div class="page-content">
        <h1>Assessment Scope</h1>
        <p>The assessment was conducted against the following authorized target(s):</p>
        <table>
            <tr><th>Target</th><th>Type</th><th>Status</th></tr>
            <tr>
                <td>{report_data.get('target', 'All authorized targets')}</td>
                <td>Local Development</td>
                <td>Authorized</td>
            </tr>
        </table>
        <p><strong>Scope Limitations:</strong> Only targets explicitly listed in the
        ASSESSMENT_ALLOWED_HOSTS configuration were assessed. No unauthorized network
        scanning, enumeration, or exploitation was performed.</p>
    </div>

    <!-- Target Information -->
    <div class="page-content">
        <h1>Target Information</h1>
        <table>
            <tr><th>Field</th><th>Value</th></tr>
            <tr><td>Target Host</td><td>{report_data.get('target', 'N/A')}</td></tr>
            <tr><td>Assessment Type</td><td>{report_data.get('report_type', 'comprehensive').replace('_', ' ').title()}</td></tr>
            <tr><td>Report Format</td><td>{report_data.get('report_format', 'pdf').upper()}</td></tr>
            <tr><td>Report Generated</td><td>{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</td></tr>
            <tr><td>Generated By</td><td>SHADOW Security Assessment Platform</td></tr>
        </table>
    </div>

    <!-- Assessment Methodology -->
    <div class="page-content">
        <div class="methodology-box">
            <h2>Assessment Methodology</h2>
            <p>SHADOW performs passive security assessment using the following methodology:</p>
            <ul>
                <li><strong>Passive Analysis Only:</strong> All assessments are performed
                using passive observation of HTTP response headers and supplied application
                responses. No active exploitation, brute force, or credential extraction
                is performed.</li>
                <li><strong>Authorized Targets Only:</strong> Assessments are restricted
                to explicitly authorized local development targets defined in the
                ASSESSMENT_ALLOWED_HOSTS configuration.</li>
                <li><strong>Multi-Module Analysis:</strong> The assessment engine
                evaluates SQL injection risks, cross-site scripting risks, security
                misconfigurations, authentication and session security, sensitive
                information exposure, insecure cookie configurations, and missing
                security headers.</li>
                <li><strong>CVSS Scoring:</strong> Findings are scored using CVSS v3.1
                methodology where sufficient evidence is available.</li>
                <li><strong>OWASP/CWE Mapping:</strong> Findings are mapped to applicable
                OWASP Top 10 (2021) categories and CWE identifiers.</li>
                <li><strong>Duplicate Detection:</strong> Duplicate findings are detected
                and merged to prevent redundant reporting.</li>
                <li><strong>Evidence Redaction:</strong> Sensitive information in evidence
                is redacted before inclusion in reports.</li>
            </ul>
        </div>
    </div>

    <!-- Vulnerability Summary -->
    <div class="page-content">
        <h1>Vulnerability Summary</h1>
        <table>
            <tr><th>Severity</th><th>Count</th><th>Percentage</th></tr>
            <tr>
                <td><span class="severity-badge sev-critical">Critical</span></td>
                <td>{severity_counts.get('critical', 0)}</td>
                <td>{self._pct(severity_counts.get('critical', 0), total_findings)}%</td>
            </tr>
            <tr>
                <td><span class="severity-badge sev-high">High</span></td>
                <td>{severity_counts.get('high', 0)}</td>
                <td>{self._pct(severity_counts.get('high', 0), total_findings)}%</td>
            </tr>
            <tr>
                <td><span class="severity-badge sev-medium">Medium</span></td>
                <td>{severity_counts.get('medium', 0)}</td>
                <td>{self._pct(severity_counts.get('medium', 0), total_findings)}%</td>
            </tr>
            <tr>
                <td><span class="severity-badge sev-low">Low</span></td>
                <td>{severity_counts.get('low', 0)}</td>
                <td>{self._pct(severity_counts.get('low', 0), total_findings)}%</td>
            </tr>
            <tr>
                <td><span class="severity-badge sev-info">Informational</span></td>
                <td>{severity_counts.get('info', 0)}</td>
                <td>{self._pct(severity_counts.get('info', 0), total_findings)}%</td>
            </tr>
            <tr><td><strong>Total</strong></td><td><strong>{total_findings}</strong></td><td><strong>100%</strong></td></tr>
        </table>
        <p>Findings are classified by severity based on CVSS scoring where evidence
        supports scoring, or by qualitative assessment of the finding type and context.</p>
    </div>

    <!-- Detailed Findings -->
    <div class="page-content">
        <h1>Detailed Findings</h1>
        <p>The following vulnerabilities were identified during the assessment.
        Findings are ordered by severity (critical to informational).</p>

        {self._generate_findings_html(sorted_vulns)}

        {f"""
        <div class="footer">
            <p>End of findings section. Total {total_findings} finding(s) documented.</p>
        </div>
        """ if sorted_vulns else """
        <div class="empty-state" style="text-align: center; padding: 2rem; color: #666;">
            <p>No vulnerabilities were identified during this assessment.</p>
        </div>
        """
        }
    </div>

    <!-- Remediation Recommendations -->
    <div class="page-content">
        <h1>Remediation Recommendations</h1>
        <p>The following recommendations are provided to address the identified
        vulnerabilities. Prioritize remediation based on severity and potential
        business impact.</p>

        {self._generate_remediation_html(sorted_vulns)}
    </div>

    <!-- Final Conclusion -->
    <div class="page-content">
        <h1>Final Conclusion</h1>
        <p>
            This security assessment identified <span style="font-weight: bold;">
            {total_findings}</span> finding(s) across the authorized target(s).
            The findings range from {severity_counts.get('critical', 0)} critical
            to {severity_counts.get('info', 0)} informational severity.
        </p>

        <p>
            <strong>Immediate Action Required:</strong>
            {severity_counts.get('critical', 0) + severity_counts.get('high', 0)}
            finding(s) of critical or high severity require immediate attention
            to reduce security risk.
        </p>

        <p>
            All findings are based on passive analysis of authorized targets only.
            No exploitation, brute force, credential extraction, or unauthorized
            scanning was performed during this assessment. Evidence has been
            redacted to prevent accidental disclosure of sensitive information.
        </p>

        <div class="footer">
            <hr>
            <p><strong>SHADOW - Security Assessment Platform</strong><br>
            Report generated on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}<br>
            Report ID: {report_data.get('id', 'N/A')}<br>
            This report is confidential and intended for authorized personnel only.</p>
        </div>
    </div>
</body>
</html>"""
        return html

    def _count_by_severity(self, vulnerabilities: list[dict]) -> dict[str, int]:
        """Count vulnerabilities by severity level."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulnerabilities:
            sev = v.get("severity", "info")
            if sev in counts:
                counts[sev] += 1
        return counts

    def _pct(self, count: int, total: int) -> str:
        """Calculate percentage string."""
        if total == 0:
            return "0.0"
        return f"{(count / total) * 100:.1f}"

    def _generate_findings_html(self, vulnerabilities: list[dict]) -> str:
        """Generate HTML for detailed findings section."""
        if not vulnerabilities:
            return ""

        html_parts = []
        for i, v in enumerate(vulnerabilities, 1):
            severity = v.get("severity", "info")
            cvss_score = v.get("cvss_score")
            cvss_display = f"{cvss_score:.1f}" if cvss_score is not None else "N/A"
            cwe_id = v.get("cwe_id", "N/A")
            owasp_cat = v.get("owasp_category", "N/A")

            html_parts.append(f"""
            <div class="finding-card">
                <div class="finding-title">
                    {i}. {html_lib.escape(str(v.get('title', 'Untitled Finding')))}
                </div>
                <div class="finding-meta">
                    <span class="severity-badge sev-{severity}">{severity.upper()}</span>
                    <span>CVSS: {cvss_display}</span>
                    <span>CWE: {cwe_id}</span>
                    <span>OWASP: {owasp_cat}</span>
                    <span>Source: {v.get('source_module', 'unknown')}</span>
                    <span>Status: {v.get('status', 'open')}</span>
                </div>
                <div style="margin-bottom: 0.5rem;">
                    <strong>Description:</strong> {html_lib.escape(str(v.get('description', 'No description available')))}
                </div>
                <div class="evidence-box">
                    <strong>Evidence:</strong><br>
                    {html_lib.escape(str(v.get('evidence', 'No evidence available')))}
                </div>
                <div class="remediation-box">
                    <div class="remediation-title">Remediation:</div>
                    {html_lib.escape(str(v.get('remediation', 'No remediation recommendation available')))}
                </div>
            </div>
            """)

        return "\n".join(html_parts)

    def _generate_remediation_html(self, vulnerabilities: list[dict]) -> str:
        """Generate HTML for remediation recommendations section."""
        if not vulnerabilities:
            return "<p>No remediation recommendations available - no findings identified.</p>"

        # Group by severity for prioritized remediation
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_vulns = sorted(
            vulnerabilities,
            key=lambda v: severity_order.get(v.get("severity", "info"), 99),
        )

        html_parts = ["<ol>"]
        for v in sorted_vulns:
            html_parts.append(f"""
            <li>
                <strong>{html_lib.escape(str(v.get('title', 'Untitled Finding')))}</strong>
                (Severity: {html_lib.escape(str(v.get('severity', 'info')))}, CVSS: {html_lib.escape(str(v.get('cvss_score', 'N/A')))})
                <br>
                {html_lib.escape(str(v.get('remediation', 'No remediation recommendation available')))}
            </li>
            """)
        html_parts.append("</ol>")

        return "\n".join(html_parts)
