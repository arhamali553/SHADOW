"""Offline SSL/TLS certificate metadata review (no network connections)."""

from datetime import datetime, timezone
from typing import Any


def _parse_iso_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class NativeCertificateAnalyzer:
    """Evaluates user-supplied certificate metadata strictly offline."""

    def analyze(self, metadata: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        issuer = str(metadata.get("issuer") or "Unknown").strip()
        subject = str(metadata.get("subject") or "Unknown").strip()
        hostname = str(metadata.get("hostname") or "").strip().lower()
        sans = [str(s).strip().lower() for s in (metadata.get("san") or []) if s]
        not_before_raw = metadata.get("valid_from") or metadata.get("not_before")
        not_after_raw = metadata.get("valid_to") or metadata.get("not_after")

        now = datetime.now(timezone.utc)
        not_before = _parse_iso_date(not_before_raw)
        not_after = _parse_iso_date(not_after_raw)
        remaining_days = (not_after - now).days if not_after else None

        findings: list[dict[str, Any]] = []
        status = "unknown"
        recommendations: list[str] = []

        if not_after is None:
            status = "insufficient_data"
            recommendations.append("Provide valid_to/not_after ISO date to assess certificate expiration.")
        elif remaining_days is not None and remaining_days < 0:
            status = "expired"
            recommendations.append("Renew and deploy a valid TLS certificate immediately.")
            findings.append({
                "title": "TLS certificate metadata indicates expired certificate",
                "category": "certificate",
                "description": f"Supplied certificate expired {abs(remaining_days)} days ago.",
                "severity": "high",
                "confidence": "medium",
                "affected_component": hostname or subject,
                "evidence": f"Subject: {subject}; Issuer: {issuer}; Valid To: {not_after.isoformat()}",
                "remediation": "Renew the certificate and verify deployment across all TLS endpoints.",
                "cwe": "CWE-298",
                "owasp": "A02:2021 - Cryptographic Failures",
            })
        elif remaining_days is not None and remaining_days <= 30:
            status = "expiring_soon"
            recommendations.append("Schedule certificate renewal before expiration.")
            findings.append({
                "title": "TLS certificate expiring within 30 days",
                "category": "certificate",
                "description": f"Supplied certificate expires in {remaining_days} days.",
                "severity": "medium",
                "confidence": "medium",
                "affected_component": hostname or subject,
                "evidence": f"Subject: {subject}; Valid To: {not_after.isoformat()}",
                "remediation": "Renew the certificate and automate renewal monitoring.",
                "cwe": "CWE-298",
                "owasp": "A02:2021 - Cryptographic Failures",
            })
        else:
            status = "valid_period"

        if issuer.lower() == subject.lower() and issuer != "Unknown":
            recommendations.append("Certificate appears self-signed; use a trusted CA for production.")
            findings.append({
                "title": "Self-signed certificate indicator in metadata",
                "category": "certificate",
                "description": "Issuer and Subject fields are identical in supplied certificate metadata.",
                "severity": "low",
                "confidence": "medium",
                "affected_component": hostname or subject,
                "evidence": f"Issuer: {issuer}; Subject: {subject}",
                "remediation": "Replace self-signed certificates with CA-signed certificates in production.",
                "cwe": "CWE-295",
                "owasp": "A02:2021 - Cryptographic Failures",
            })

        hostname_match = None
        if hostname:
            candidates = sans if sans else [subject.lower()]
            hostname_match = any(
                c == hostname or (c.startswith("*.") and hostname.endswith(c[1:]))
                for c in candidates
            )
            if not hostname_match:
                findings.append({
                    "title": "Supplied hostname not matched in certificate metadata",
                    "category": "certificate",
                    "description": f"Hostname '{hostname}' did not match supplied SAN/subject entries.",
                    "severity": "medium",
                    "confidence": "medium",
                    "affected_component": hostname,
                    "evidence": f"Hostname: {hostname}; SANs: {sans}",
                    "remediation": "Ensure the TLS certificate includes the hostname in Subject Alternative Name (SAN).",
                    "cwe": "CWE-297",
                    "owasp": "A02:2021 - Cryptographic Failures",
                })

        summary = {
            "source": "user_supplied_metadata",
            "independently_verified": False,
            "verification_note": "Offline metadata review only. No live TLS handshake or trust chain verification was performed.",
            "issuer": issuer,
            "subject": subject,
            "hostname": hostname or None,
            "san": sans,
            "hostname_match": hostname_match,
            "valid_from": not_before.isoformat() if not_before else None,
            "valid_to": not_after.isoformat() if not_after else None,
            "remaining_days": remaining_days,
            "status": status,
            "recommendations": recommendations,
        }
        return summary, findings


native_certificate_analyzer = NativeCertificateAnalyzer()
