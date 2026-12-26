"""Actionable remediation recommendations mapped to CWE and OWASP."""

from typing import Any

_RECOMMENDATIONS: dict[str, dict[str, str]] = {
    "content-security-policy": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 - Security Misconfiguration",
        "priority": "high",
        "remediation": "Define a strict Content-Security-Policy header (e.g. default-src 'self') and avoid 'unsafe-inline' or 'unsafe-eval'.",
    },
    "strict-transport-security": {
        "cwe": "CWE-319",
        "owasp": "A02:2021 - Cryptographic Failures",
        "priority": "high",
        "remediation": "Enable Strict-Transport-Security with max-age=31536000; includeSubDomains on HTTPS responses.",
    },
    "x-frame-options": {
        "cwe": "CWE-1021",
        "owasp": "A05:2021 - Security Misconfiguration",
        "priority": "medium",
        "remediation": "Set X-Frame-Options to DENY or SAMEORIGIN (or use CSP frame-ancestors).",
    },
    "x-content-type-options": {
        "cwe": "CWE-16",
        "owasp": "A05:2021 - Security Misconfiguration",
        "priority": "low",
        "remediation": "Set X-Content-Type-Options: nosniff on all responses.",
    },
    "cookie": {
        "cwe": "CWE-614",
        "owasp": "A05:2021 - Security Misconfiguration",
        "priority": "medium",
        "remediation": "Set Secure, HttpOnly, and SameSite=Lax or Strict attributes on session cookies.",
    },
    "certificate": {
        "cwe": "CWE-295",
        "owasp": "A02:2021 - Cryptographic Failures",
        "priority": "high",
        "remediation": "Renew expiring/expired TLS certificates and verify hostname SAN coverage via a trusted CA.",
    },
    "configuration": {
        "cwe": "CWE-16",
        "owasp": "A05:2021 - Security Misconfiguration",
        "priority": "medium",
        "remediation": "Disable debug/verbose error output in production and enforce least-privilege security policies.",
    },
}


class RecommendationEngine:
    """Attaches CWE, OWASP, priority, and remediation text to findings."""

    def enrich(self, finding: dict[str, Any]) -> dict[str, Any]:
        result = dict(finding)
        key = str(result.get("category", "")).lower()
        title_lower = str(result.get("title", "")).lower()

        ref = _RECOMMENDATIONS.get(key)
        if not ref:
            for k, val in _RECOMMENDATIONS.items():
                if k in title_lower:
                    ref = val
                    break
        if ref:
            result.setdefault("cwe", ref["cwe"])
            result.setdefault("owasp", ref["owasp"])
            result.setdefault("priority", ref["priority"])
            result.setdefault("remediation", ref["remediation"])
        else:
            result.setdefault("cwe", "CWE-16")
            result.setdefault("owasp", "A05:2021 - Security Misconfiguration")
            result.setdefault("priority", result.get("severity", "medium"))
        return result


recommendation_engine = RecommendationEngine()
