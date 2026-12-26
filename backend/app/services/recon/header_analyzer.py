"""HTTP status and security header analysis.

Evaluates HTTP response status codes and security headers for
common configuration issues. Purely passive - no additional
requests are made.
"""

from app.models.assessment import Severity


class HeaderAnalyzer:
    """Analyzes HTTP status codes and security headers."""

    SECURITY_HEADERS = [
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-resource-policy",
        "cross-origin-embedder-policy",
        "cross-origin-opener-policy",
    ]

    def analyze(
        self,
        status_code: int | None,
        headers: dict[str, str],
    ) -> dict:
        """Analyze HTTP status and headers.

        Returns a dict with:
        - status_code: the HTTP status code
        - status_category: informational / success / redirection / client_error / server_error
        - security_headers: dict of present security headers
        - missing_headers: list of missing recommended security headers
        - findings: list of finding dicts
        """
        headers_lower = {k.lower().strip(): v.strip() for k, v in headers.items()}

        status_category = self._categorize_status(status_code)

        present_headers = {}
        missing_headers = []
        for header in self.SECURITY_HEADERS:
            if header in headers_lower:
                present_headers[header] = headers_lower[header]
            else:
                missing_headers.append(header)

        findings = []

        # Status code findings
        if status_code is not None:
            if status_code >= 500:
                findings.append(
                    self._finding(
                        title=f"Server error status {status_code}",
                        description=(
                            f"The target returned HTTP {status_code}, indicating a "
                            "server-side error. This may indicate misconfiguration "
                            "or service unavailability."
                        ),
                        severity=Severity.MEDIUM,
                        evidence=f"HTTP status code: {status_code}",
                        remediation=(
                            "Investigate the server error and ensure the service "
                            "is properly configured and running."
                        ),
                    )
                )
            elif status_code >= 400:
                findings.append(
                    self._finding(
                        title=f"Client error status {status_code}",
                        description=(
                            f"The target returned HTTP {status_code}, indicating a "
                            "client-side error. Verify the request path and method."
                        ),
                        severity=Severity.LOW,
                        evidence=f"HTTP status code: {status_code}",
                        remediation=(
                            "Verify the requested resource exists and the correct "
                            "HTTP method is being used."
                        ),
                    )
                )

        # Missing security header findings
        if "content-security-policy" in missing_headers:
            findings.append(
                self._finding(
                    title="Missing Content-Security-Policy header",
                    description=(
                        "No Content-Security-Policy header is present, increasing "
                        "the risk of cross-site scripting (XSS) and data injection."
                    ),
                    severity=Severity.MEDIUM,
                    evidence="Header 'Content-Security-Policy' is absent.",
                    remediation=(
                        "Add a Content-Security-Policy header restricting sources "
                        "for scripts, styles, images, and other content."
                    ),
                )
            )

        if "strict-transport-security" in missing_headers:
            findings.append(
                self._finding(
                    title="Missing Strict-Transport-Security header",
                    description=(
                        "No Strict-Transport-Security header is present, meaning "
                        "browsers are not instructed to use HTTPS exclusively."
                    ),
                    severity=Severity.MEDIUM,
                    evidence="Header 'Strict-Transport-Security' is absent.",
                    remediation=(
                        "Add a Strict-Transport-Security header, e.g. "
                        "\"max-age=31536000; includeSubDomains\"."
                    ),
                )
            )

        if "x-frame-options" in missing_headers:
            findings.append(
                self._finding(
                    title="Missing X-Frame-Options header",
                    description=(
                        "No X-Frame-Options header is present, leaving the page "
                        "potentially vulnerable to clickjacking."
                    ),
                    severity=Severity.LOW,
                    evidence="Header 'X-Frame-Options' is absent.",
                    remediation=(
                        "Add an X-Frame-Options header, e.g. \"DENY\" or \"SAMEORIGIN\"."
                    ),
                )
            )

        if "x-content-type-options" in missing_headers:
            findings.append(
                self._finding(
                    title="Missing X-Content-Type-Options header",
                    description=(
                        "No X-Content-Type-Options header set to \"nosniff\", "
                        "which can allow MIME-type sniffing."
                    ),
                    severity=Severity.LOW,
                    evidence="Header 'X-Content-Type-Options' is absent.",
                    remediation=(
                        "Add \"X-Content-Type-Options: nosniff\" to prevent "
                        "MIME-type sniffing."
                    ),
                )
            )

        if "referrer-policy" in missing_headers:
            findings.append(
                self._finding(
                    title="Missing Referrer-Policy header",
                    description=(
                        "No Referrer-Policy header is present, which may cause "
                        "full URLs to be sent in the Referer header."
                    ),
                    severity=Severity.INFO,
                    evidence="Header 'Referrer-Policy' is absent.",
                    remediation=(
                        "Add a Referrer-Policy header, e.g. \"no-referrer\" or "
                        "\"strict-origin-when-cross-origin\"."
                    ),
                )
            )

        return {
            "status_code": status_code,
            "status_category": status_category,
            "security_headers": present_headers,
            "missing_headers": missing_headers,
            "findings": findings,
        }

    def _categorize_status(self, status_code: int | None) -> str | None:
        """Categorize an HTTP status code."""
        if status_code is None:
            return None
        if 100 <= status_code < 200:
            return "informational"
        if 200 <= status_code < 300:
            return "success"
        if 300 <= status_code < 400:
            return "redirection"
        if 400 <= status_code < 500:
            return "client_error"
        if 500 <= status_code < 600:
            return "server_error"
        return "unknown"

    def _finding(
        self,
        title: str,
        description: str,
        severity: Severity,
        evidence: str,
        remediation: str,
    ) -> dict:
        return {
            "title": title,
            "description": description,
            "severity": severity.value,
            "evidence": evidence,
            "remediation": remediation,
        }
