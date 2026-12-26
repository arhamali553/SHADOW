"""Offline Set-Cookie security attribute analyzer.

Never stores or returns actual cookie values.
"""

from typing import Any

from app.services.native_engine.evidence_manager import evidence_manager


class NativeCookieAnalyzer:
    """Evaluates one or more Set-Cookie headers offline."""

    def analyze(self, url: str, set_cookies: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        safe_url = evidence_manager.redact_url(url)
        observations: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []

        for raw in set_cookies or []:
            if not raw or not str(raw).strip():
                continue
            parts = [p.strip() for p in str(raw).split(";") if p.strip()]
            first = parts[0]
            name = first.split("=", 1)[0].strip() if "=" in first else "unknown_cookie"

            attrs: dict[str, str | bool] = {
                "secure": False,
                "httponly": False,
                "samesite": None,
                "domain": None,
                "path": None,
                "expires": None,
                "max_age": None,
            }

            for attr in parts[1:]:
                low = attr.lower()
                if low == "secure":
                    attrs["secure"] = True
                elif low == "httponly":
                    attrs["httponly"] = True
                elif low.startswith("samesite="):
                    attrs["samesite"] = attr.split("=", 1)[1].strip()
                elif low.startswith("domain="):
                    attrs["domain"] = attr.split("=", 1)[1].strip()
                elif low.startswith("path="):
                    attrs["path"] = attr.split("=", 1)[1].strip()
                elif low.startswith("expires="):
                    attrs["expires"] = attr.split("=", 1)[1].strip()
                elif low.startswith("max-age="):
                    attrs["max_age"] = attr.split("=", 1)[1].strip()

            redacted_line = evidence_manager.redact_cookie_header(str(raw))
            issues: list[str] = []

            if not attrs["secure"]:
                issues.append("missing_secure")
                findings.append({
                    "title": f"Cookie missing Secure attribute: {name}",
                    "category": "cookie",
                    "description": f"Cookie '{name}' can be transmitted over unencrypted HTTP.",
                    "severity": "medium",
                    "confidence": "high",
                    "affected_component": f"{safe_url} [cookie:{name}]",
                    "evidence": f"Set-Cookie: {redacted_line}",
                    "remediation": "Add the Secure attribute to ensure HTTPS-only transmission.",
                    "cwe": "CWE-614",
                    "owasp": "A05:2021 - Security Misconfiguration",
                })

            if not attrs["httponly"]:
                issues.append("missing_httponly")
                findings.append({
                    "title": f"Cookie missing HttpOnly attribute: {name}",
                    "category": "cookie",
                    "description": f"Cookie '{name}' is accessible to client-side scripts.",
                    "severity": "medium",
                    "confidence": "high",
                    "affected_component": f"{safe_url} [cookie:{name}]",
                    "evidence": f"Set-Cookie: {redacted_line}",
                    "remediation": "Add the HttpOnly attribute to protect session cookies from script access.",
                    "cwe": "CWE-1004",
                    "owasp": "A05:2021 - Security Misconfiguration",
                })

            samesite = str(attrs["samesite"] or "").lower()
            if not samesite:
                issues.append("missing_samesite")
                findings.append({
                    "title": f"Cookie missing SameSite attribute: {name}",
                    "category": "cookie",
                    "description": f"Cookie '{name}' omits SameSite, increasing CSRF risk.",
                    "severity": "low",
                    "confidence": "high",
                    "affected_component": f"{safe_url} [cookie:{name}]",
                    "evidence": f"Set-Cookie: {redacted_line}",
                    "remediation": "Add SameSite=Lax or SameSite=Strict.",
                    "cwe": "CWE-352",
                    "owasp": "A05:2021 - Security Misconfiguration",
                })
            elif samesite == "none" and not attrs["secure"]:
                issues.append("samesite_none_without_secure")
                findings.append({
                    "title": f"Cookie uses SameSite=None without Secure: {name}",
                    "category": "cookie",
                    "description": f"Cookie '{name}' sets SameSite=None without Secure, which modern browsers reject or downgrade.",
                    "severity": "medium",
                    "confidence": "high",
                    "affected_component": f"{safe_url} [cookie:{name}]",
                    "evidence": f"Set-Cookie: {redacted_line}",
                    "remediation": "Pair SameSite=None with Secure, or switch to SameSite=Lax/Strict.",
                    "cwe": "CWE-614",
                    "owasp": "A05:2021 - Security Misconfiguration",
                })

            observations.append({
                "cookie_name": name,
                "value_stored": False,
                "redacted_header": redacted_line,
                "attributes": attrs,
                "is_session_cookie": attrs["expires"] is None and attrs["max_age"] is None,
                "issues": issues,
            })

        return observations, findings


native_cookie_analyzer = NativeCookieAnalyzer()
