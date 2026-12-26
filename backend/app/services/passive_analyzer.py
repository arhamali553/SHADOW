"""Passive security header analyzer.

Evaluates supplied HTTP response headers for common security misconfigurations
without sending any network requests. This module receives headers that have
already been fetched by the assessment engine (within authorized scope only)
and produces structured findings.

No exploitation, brute force, credential extraction, or active network
scanning is performed here.
"""

from dataclasses import dataclass
from typing import Optional

from app.models.assessment import Severity


@dataclass
class HeaderAnalysisResult:
    """Result of analyzing a single security header."""

    title: str
    description: str
    severity: Severity
    evidence: str
    remediation: str


class PassiveAnalyzer:
    """Analyzes HTTP response headers for security best practices."""

    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self.url: str = ""

    def set_response(self, url: str, headers: dict[str, str]) -> None:
        """Supply an HTTP response URL and headers for analysis."""
        self.url = url
        # Normalize header names to lowercase for case-insensitive lookup
        self.headers = {k.lower().strip(): v.strip() for k, v in headers.items()}

    def analyze(self) -> list[dict]:
        """Run all passive header checks and return a list of findings."""
        findings: list[dict] = []

        findings.extend(self._check_content_security_policy())
        findings.extend(self._check_strict_transport_security())
        findings.extend(self._check_x_frame_options())
        findings.extend(self._check_x_content_type_options())
        findings.extend(self._check_referrer_policy())
        findings.extend(self._check_cookie_security())

        return findings

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def _check_content_security_policy(self) -> list[dict]:
        csp = self.headers.get("content-security-policy")
        if not csp:
            return [
                self._finding(
                    title="Missing Content-Security-Policy header",
                    description=(
                        "The HTTP response does not include a Content-Security-Policy "
                        "header, which increases the risk of cross-site scripting (XSS) "
                        "and data injection attacks."
                    ),
                    severity=Severity.MEDIUM,
                    evidence=f"URL: {self.url}\nHeader 'Content-Security-Policy' is absent.",
                    remediation=(
                        "Add a Content-Security-Policy header that restricts sources "
                        "for scripts, styles, images, and other content. Start with a "
                        "restrictive policy such as \"default-src 'self'\" and adjust "
                        "as needed."
                    ),
                )
            ]
        return []

    def _check_strict_transport_security(self) -> list[dict]:
        hsts = self.headers.get("strict-transport-security")
        if not hsts:
            return [
                self._finding(
                    title="Missing Strict-Transport-Security header",
                    description=(
                        "The HTTP response does not include a Strict-Transport-Security "
                        "header, which means browsers are not instructed to use HTTPS "
                        "exclusively, exposing users to downgrade attacks."
                    ),
                    severity=Severity.MEDIUM,
                    evidence=f"URL: {self.url}\nHeader 'Strict-Transport-Security' is absent.",
                    remediation=(
                        "Add a Strict-Transport-Security header, e.g. "
                        "\"max-age=31536000; includeSubDomains\", to enforce HTTPS."
                    ),
                )
            ]
        return []

    def _check_x_frame_options(self) -> list[dict]:
        xfo = self.headers.get("x-frame-options")
        if not xfo:
            return [
                self._finding(
                    title="Missing X-Frame-Options header",
                    description=(
                        "The HTTP response does not include an X-Frame-Options header, "
                        "which leaves the page vulnerable to clickjacking attacks."
                    ),
                    severity=Severity.LOW,
                    evidence=f"URL: {self.url}\nHeader 'X-Frame-Options' is absent.",
                    remediation=(
                        "Add an X-Frame-Options header, e.g. \"DENY\" or "
                        "\"SAMEORIGIN\", to prevent clickjacking."
                    ),
                )
            ]
        return []

    def _check_x_content_type_options(self) -> list[dict]:
        xcto = self.headers.get("x-content-type-options")
        if not xcto:
            return [
                self._finding(
                    title="Missing X-Content-Type-Options header",
                    description=(
                        "The HTTP response does not include an X-Content-Type-Options "
                        "header set to \"nosniff\", which can allow MIME-type sniffing."
                    ),
                    severity=Severity.LOW,
                    evidence=f"URL: {self.url}\nHeader 'X-Content-Type-Options' is absent.",
                    remediation=(
                        "Add \"X-Content-Type-Options: nosniff\" to prevent MIME-type "
                        "sniffing."
                    ),
                )
            ]
        return []

    def _check_referrer_policy(self) -> list[dict]:
        rp = self.headers.get("referrer-policy")
        if not rp:
            return [
                self._finding(
                    title="Missing Referrer-Policy header",
                    description=(
                        "The HTTP response does not include a Referrer-Policy header, "
                        "which may cause the browser to send full URLs in the Referer "
                        "header to third-party sites."
                    ),
                    severity=Severity.INFO,
                    evidence=f"URL: {self.url}\nHeader 'Referrer-Policy' is absent.",
                    remediation=(
                        "Add a Referrer-Policy header, e.g. \"no-referrer\" or "
                        "\"strict-origin-when-cross-origin\", to control referrer "
                        "information leakage."
                    ),
                )
            ]
        return []

    def _check_cookie_security(self) -> list[dict]:
        findings: list[dict] = []
        set_cookie = self.headers.get("set-cookie")
        if not set_cookie:
            return findings

        cookie_lower = set_cookie.lower()
        cookie_name = set_cookie.split(";")[0].split("=")[0] if "=" in set_cookie else "cookie"

        if "httponly" not in cookie_lower:
            findings.append(
                self._finding(
                    title=f"Cookie missing HttpOnly attribute: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' does not have the HttpOnly attribute, "
                        "making it accessible to client-side JavaScript and vulnerable to "
                        "theft via XSS."
                    ),
                    severity=Severity.MEDIUM,
                    evidence=f"URL: {self.url}\nSet-Cookie: {set_cookie[:200]}",
                    remediation=(
                        "Add the HttpOnly attribute to all session-sensitive cookies to "
                        "prevent JavaScript access."
                    ),
                )
            )

        if "secure" not in cookie_lower:
            findings.append(
                self._finding(
                    title=f"Cookie missing Secure attribute: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' does not have the Secure attribute, "
                        "allowing it to be sent over unencrypted HTTP connections."
                    ),
                    severity=Severity.MEDIUM,
                    evidence=f"URL: {self.url}\nSet-Cookie: {set_cookie[:200]}",
                    remediation=(
                        "Add the Secure attribute to all cookies to ensure they are only "
                        "transmitted over HTTPS."
                    ),
                )
            )

        if "samesite" not in cookie_lower:
            findings.append(
                self._finding(
                    title=f"Cookie missing SameSite attribute: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' does not have the SameSite attribute, "
                        "which increases the risk of cross-site request forgery (CSRF)."
                    ),
                    severity=Severity.LOW,
                    evidence=f"URL: {self.url}\nSet-Cookie: {set_cookie[:200]}",
                    remediation=(
                        "Add the SameSite attribute (e.g. \"Strict\" or \"Lax\") to cookies "
                        "to mitigate CSRF attacks."
                    ),
                )
            )

        return findings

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
