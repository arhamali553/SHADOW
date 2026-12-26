"""Offline HTTP security header analyzer for SHADOW native engine."""

from typing import Any

from app.services.native_engine.evidence_manager import evidence_manager

SECURITY_HEADER_SPECS: list[dict[str, Any]] = [
    {
        "header": "content-security-policy",
        "display": "Content-Security-Policy",
        "severity": "medium",
        "recommended": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "implication": "Increases exposure to XSS and unauthorized script/data injection.",
        "cwe": "CWE-693",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "strict-transport-security",
        "display": "Strict-Transport-Security",
        "severity": "medium",
        "recommended": "max-age=31536000; includeSubDomains",
        "implication": "Browsers are not instructed to enforce HTTPS exclusively.",
        "cwe": "CWE-319",
        "owasp": "A02:2021 - Cryptographic Failures",
    },
    {
        "header": "x-frame-options",
        "display": "X-Frame-Options",
        "severity": "low",
        "recommended": "DENY",
        "implication": "May allow clickjacking if CSP frame-ancestors is also absent.",
        "cwe": "CWE-1021",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "x-content-type-options",
        "display": "X-Content-Type-Options",
        "severity": "low",
        "recommended": "nosniff",
        "implication": "Allows MIME-type sniffing on older or permissive browsers.",
        "cwe": "CWE-16",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "referrer-policy",
        "display": "Referrer-Policy",
        "severity": "info",
        "recommended": "strict-origin-when-cross-origin",
        "implication": "May leak path or query details in Referer headers.",
        "cwe": "CWE-200",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "permissions-policy",
        "display": "Permissions-Policy",
        "severity": "info",
        "recommended": "camera=(), microphone=(), geolocation=()",
        "implication": "Browser features are not explicitly restricted.",
        "cwe": "CWE-16",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "cache-control",
        "display": "Cache-Control",
        "severity": "info",
        "recommended": "no-store (for sensitive authenticated responses)",
        "implication": "Shared or browser caches may retain sensitive content.",
        "cwe": "CWE-525",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "cross-origin-resource-policy",
        "display": "Cross-Origin-Resource-Policy",
        "severity": "info",
        "recommended": "same-origin",
        "implication": "Resources may be read across origins without explicit restriction.",
        "cwe": "CWE-346",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "cross-origin-embedder-policy",
        "display": "Cross-Origin-Embedder-Policy",
        "severity": "info",
        "recommended": "require-corp",
        "implication": "Cross-origin isolation protections are not explicitly enabled.",
        "cwe": "CWE-346",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    {
        "header": "cross-origin-opener-policy",
        "display": "Cross-Origin-Opener-Policy",
        "severity": "info",
        "recommended": "same-origin",
        "implication": "Browsing context group is not isolated from cross-origin popups.",
        "cwe": "CWE-346",
        "owasp": "A05:2021 - Security Misconfiguration",
    },
]


class NativeHeaderAnalyzer:
    """Evaluates supplied HTTP response headers offline."""

    def analyze(self, url: str, headers: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        safe_url = evidence_manager.redact_url(url)
        normalized = {k.lower().strip(): str(v).strip() for k, v in (headers or {}).items() if not isinstance(v, list)}
        observations: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []

        for spec in SECURITY_HEADER_SPECS:
            key = spec["header"]
            value = normalized.get(key)
            present = bool(value)

            obs = {
                "header": spec["display"],
                "present": present,
                "current_value": evidence_manager.redact_text(value) if present else None,
                "recommended_value": spec["recommended"],
                "status": "present" if present else "missing",
                "severity": "info" if present else spec["severity"],
                "confidence": "high",
                "implication": spec["implication"],
            }

            if present and key == "content-security-policy":
                lower_val = value.lower()
                if "'unsafe-eval'" in lower_val or "'unsafe-inline'" in lower_val:
                    obs["status"] = "weak"
                    obs["severity"] = "low"
                    findings.append({
                        "title": "Weak Content-Security-Policy directive",
                        "category": "content-security-policy",
                        "description": "CSP allows 'unsafe-inline' or 'unsafe-eval', weakening XSS protection.",
                        "severity": "low",
                        "confidence": "high",
                        "affected_component": safe_url or "HTTP Response",
                        "evidence": f"URL: {safe_url}\nContent-Security-Policy: {evidence_manager.redact_text(value)}",
                        "remediation": "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes.",
                        "cwe": spec["cwe"],
                        "owasp": spec["owasp"],
                    })
            elif present and key == "x-content-type-options" and value.lower() != "nosniff":
                obs["status"] = "weak"
                obs["severity"] = "low"
                findings.append({
                    "title": "Invalid X-Content-Type-Options value",
                    "category": "x-content-type-options",
                    "description": f"Expected 'nosniff', found '{value}'.",
                    "severity": "low",
                    "confidence": "high",
                    "affected_component": safe_url or "HTTP Response",
                    "evidence": f"URL: {safe_url}\nX-Content-Type-Options: {value}",
                    "remediation": "Set X-Content-Type-Options: nosniff.",
                    "cwe": spec["cwe"],
                    "owasp": spec["owasp"],
                })
            elif present and key == "strict-transport-security":
                if "max-age=0" in value.lower():
                    obs["status"] = "weak"
                    obs["severity"] = "medium"
                    findings.append({
                        "title": "Disabled Strict-Transport-Security policy",
                        "category": "strict-transport-security",
                        "description": "HSTS header sets max-age=0, effectively disabling HTTPS enforcement.",
                        "severity": "medium",
                        "confidence": "high",
                        "affected_component": safe_url or "HTTP Response",
                        "evidence": f"URL: {safe_url}\nStrict-Transport-Security: {value}",
                        "remediation": f"Set Strict-Transport-Security to '{spec['recommended']}'.",
                        "cwe": spec["cwe"],
                        "owasp": spec["owasp"],
                    })
            elif not present:
                findings.append({
                    "title": f"Missing {spec['display']} header",
                    "category": key,
                    "description": spec["implication"],
                    "severity": spec["severity"],
                    "confidence": "high",
                    "affected_component": safe_url or "HTTP Response",
                    "evidence": f"URL: {safe_url}\nHeader '{spec['display']}' is absent.",
                    "remediation": f"Add header '{spec['display']}: {spec['recommended']}'.",
                    "cwe": spec["cwe"],
                    "owasp": spec["owasp"],
                })

            observations.append(obs)

        return observations, findings


native_header_analyzer = NativeHeaderAnalyzer()
