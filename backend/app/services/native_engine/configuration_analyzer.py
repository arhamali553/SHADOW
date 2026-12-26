"""Offline defensive web application configuration analyzer."""

from typing import Any

from app.services.native_engine.evidence_manager import evidence_manager


class NativeConfigurationAnalyzer:
    """Reviews supplied configuration exports and response metadata offline."""

    def analyze(self, config: dict[str, Any], headers: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        cfg = config or {}
        norm_headers = {k.lower().strip(): str(v).strip() for k, v in (headers or {}).items() if not isinstance(v, list)}

        if cfg.get("debug") is True or str(cfg.get("debug", "")).lower() == "true":
            findings.append({
                "title": "Debug mode enabled in configuration",
                "category": "configuration",
                "description": "Application configuration indicates debug mode is enabled.",
                "severity": "medium",
                "confidence": "high",
                "affected_component": "application_config",
                "evidence": "config.debug = true",
                "remediation": "Disable debug mode in production environments.",
                "cwe": "CWE-489",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

        if cfg.get("verbose_errors") is True or cfg.get("stack_traces") is True:
            findings.append({
                "title": "Verbose error reporting enabled",
                "category": "configuration",
                "description": "Detailed error or stack trace output may expose internal paths or dependencies.",
                "severity": "low",
                "confidence": "high",
                "affected_component": "application_config",
                "evidence": "config.verbose_errors/stack_traces = true",
                "remediation": "Return generic error messages to clients and log details server-side.",
                "cwe": "CWE-209",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

        if cfg.get("https_only") is False:
            findings.append({
                "title": "HTTPS-only policy disabled",
                "category": "configuration",
                "description": "Supplied configuration does not enforce HTTPS-only access.",
                "severity": "medium",
                "confidence": "high",
                "affected_component": "application_config",
                "evidence": "config.https_only = false",
                "remediation": "Enforce HTTPS redirects and enable HSTS.",
                "cwe": "CWE-319",
                "owasp": "A02:2021 - Cryptographic Failures",
            })

        cors = str(cfg.get("cors_allow_origin") or norm_headers.get("access-control-allow-origin") or "").strip()
        if cors == "*":
            findings.append({
                "title": "Wildcard CORS Access-Control-Allow-Origin",
                "category": "configuration",
                "description": "CORS policy allows requests from any origin ('*').",
                "severity": "low",
                "confidence": "high",
                "affected_component": "cors_policy",
                "evidence": "Access-Control-Allow-Origin: *",
                "remediation": "Restrict CORS allowed origins to explicitly trusted domains.",
                "cwe": "CWE-942",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

        server_hdr = norm_headers.get("server")
        if server_hdr and any(ch.isdigit() for ch in server_hdr):
            findings.append({
                "title": "Server version disclosure in response header",
                "category": "configuration",
                "description": "The Server header exposes version information that aids fingerprinting.",
                "severity": "info",
                "confidence": "high",
                "affected_component": "http_headers",
                "evidence": f"Server: {evidence_manager.redact_text(server_hdr)}",
                "remediation": "Suppress version banners from Server response headers.",
                "cwe": "CWE-200",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

        powered_by = norm_headers.get("x-powered-by")
        if powered_by:
            findings.append({
                "title": "Technology disclosure via X-Powered-By",
                "category": "configuration",
                "description": "The X-Powered-By header exposes backend framework details.",
                "severity": "info",
                "confidence": "high",
                "affected_component": "http_headers",
                "evidence": f"X-Powered-By: {evidence_manager.redact_text(powered_by)}",
                "remediation": "Remove the X-Powered-By header in production responses.",
                "cwe": "CWE-200",
                "owasp": "A05:2021 - Security Misconfiguration",
            })

        return findings


native_configuration_analyzer = NativeConfigurationAnalyzer()
