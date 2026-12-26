"""Orchestrator for SHADOW's offline native passive security analysis engine."""

from datetime import datetime, timezone
from typing import Any

from app.services.native_engine.certificate_analyzer import native_certificate_analyzer
from app.services.native_engine.configuration_analyzer import native_configuration_analyzer
from app.services.native_engine.cookie_analyzer import native_cookie_analyzer
from app.services.native_engine.deduplication import deduplicator
from app.services.native_engine.evidence_manager import evidence_manager
from app.services.native_engine.header_analyzer import native_header_analyzer
from app.services.native_engine.recommendation_engine import recommendation_engine
from app.services.native_engine.risk_classifier import risk_classifier


class NativeAnalysisEngine:
    """Runs offline defensive analysis on supplied HTTP/HAR/cert/config data."""

    def analyze_bundle(
        self,
        url: str = "",
        headers: dict[str, Any] | None = None,
        set_cookies: list[str] | None = None,
        certificate: dict[str, Any] | None = None,
        configuration: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        coverage: list[str] = []
        raw_findings: list[dict[str, Any]] = []
        header_observations: list[dict[str, Any]] = []
        cookie_observations: list[dict[str, Any]] = []
        cert_summary: dict[str, Any] | None = None

        hdrs = headers or {}
        cookies = list(set_cookies or [])

        # Pull Set-Cookie values out of headers if present
        for k, v in list(hdrs.items()):
            if k.lower().strip() == "set-cookie":
                if isinstance(v, list):
                    cookies.extend(str(item) for item in v)
                elif v:
                    cookies.append(str(v))

        if hdrs:
            coverage.append("http_security_headers")
            h_obs, h_findings = native_header_analyzer.analyze(url, hdrs)
            header_observations.extend(h_obs)
            raw_findings.extend(h_findings)

        if cookies:
            coverage.append("cookie_security_attributes")
            c_obs, c_findings = native_cookie_analyzer.analyze(url, cookies)
            cookie_observations.extend(c_obs)
            raw_findings.extend(c_findings)

        if certificate:
            coverage.append("certificate_metadata")
            cert_summary, cert_findings = native_certificate_analyzer.analyze(certificate)
            raw_findings.extend(cert_findings)

        if configuration or hdrs:
            coverage.append("defensive_configuration")
            cfg_findings = native_configuration_analyzer.analyze(configuration or {}, hdrs)
            raw_findings.extend(cfg_findings)

        enriched = [recommendation_engine.enrich(f) for f in raw_findings]
        unique_findings, duplicate_count = deduplicator.deduplicate(enriched)
        risk_summary = risk_classifier.classify_summary(unique_findings, coverage_areas=coverage)

        return {
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "mode": "offline_passive",
            "url": evidence_manager.redact_url(url),
            "redacted_headers": evidence_manager.redact_headers(hdrs),
            "header_observations": header_observations,
            "cookie_observations": cookie_observations,
            "certificate_review": cert_summary,
            "findings": unique_findings,
            "duplicate_count": duplicate_count,
            "risk_summary": risk_summary,
        }

    def analyze_har(self, har_data: dict[str, Any], max_entries: int = 50) -> dict[str, Any]:
        """Analyze sanitized HAR entries strictly offline."""
        entries = ((har_data or {}).get("log") or {}).get("entries") or []
        if not isinstance(entries, list):
            raise ValueError("Invalid HAR structure: log.entries must be a list")

        inspected_entries: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        coverage: set[str] = set()

        for entry in entries[:max_entries]:
            req = entry.get("request") or {}
            res = entry.get("response") or {}
            raw_url = str(req.get("url") or "")
            safe_url = evidence_manager.redact_url(raw_url)

            res_headers: dict[str, Any] = {}
            set_cookies: list[str] = []
            for h in res.get("headers") or []:
                name = str(h.get("name") or "").strip()
                val = str(h.get("value") or "")
                if not name:
                    continue
                if name.lower() == "set-cookie":
                    set_cookies.append(val)
                else:
                    res_headers[name] = val

            req_headers = {
                str(h.get("name") or ""): str(h.get("value") or "")
                for h in (req.get("headers") or [])
                if h.get("name")
            }

            result = self.analyze_bundle(
                url=safe_url,
                headers=res_headers,
                set_cookies=set_cookies,
            )
            coverage.update(result["risk_summary"]["coverage_areas"])
            all_findings.extend(result["findings"])

            inspected_entries.append({
                "method": req.get("method", "GET"),
                "url": safe_url,
                "status": res.get("status"),
                "content_type": (res.get("content") or {}).get("mimeType"),
                "response_size": (res.get("content") or {}).get("size"),
                "time_ms": entry.get("time"),
                "request_headers": evidence_manager.redact_headers(req_headers),
                "response_headers": evidence_manager.redact_headers(res_headers),
                "findings_count": len(result["findings"]),
            })

        unique_findings, duplicate_count = deduplicator.deduplicate(all_findings)
        risk_summary = risk_classifier.classify_summary(unique_findings, coverage_areas=sorted(coverage))

        return {
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "mode": "offline_har_passive",
            "entries_processed": len(inspected_entries),
            "entries": inspected_entries,
            "findings": unique_findings,
            "duplicate_count": duplicate_count,
            "risk_summary": risk_summary,
        }


native_engine = NativeAnalysisEngine()
