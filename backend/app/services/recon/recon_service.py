"""Reconnaissance service - orchestration and asset inventory management.

Coordinates DNS analysis, SSL/TLS certificate analysis, passive technology
detection, and HTTP header analysis. Maintains the asset inventory with
relationships for graph-based visualization.

All operations are passive and restricted to authorized targets.
"""

import socket
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

from app.core.config import settings
from app.core.database import db
from app.crud.reconnaissance import (
    COLLECTION_ASSETS,
    COLLECTION_ASSET_RELATIONSHIPS,
    COLLECTION_DNS_RECORDS,
    COLLECTION_RECON_RESULTS,
    COLLECTION_SSL_CERTIFICATES,
    COLLECTION_WEB_TECHNOLOGIES,
    create_asset,
    create_asset_relationship,
    create_dns_record,
    create_recon_result,
    create_ssl_certificate,
    create_web_technology,
    get_asset,
    get_assets_by_owner,
    get_assets_by_type,
    get_dns_records_by_asset,
    get_recon_result,
    get_recon_results_by_owner,
    get_ssl_certificate_by_asset,
    get_web_technologies_by_asset,
)
from app.models.reconnaissance import (
    AssetRelationshipCreate,
    AssetType,
    DNSRecordBase,
    ReconResultCreate,
    RelationshipType,
    SSLCertificateBase,
    WebTechnologyBase,
)
from app.services.recon.dns_analyzer import DNSAnalyzer
from app.services.recon.header_analyzer import HeaderAnalyzer
from app.services.recon.ssl_analyzer import SSLAnalyzer
from app.services.recon.tech_detector import TechDetector

# In-memory registry of running recon tasks: task_id -> task info
_running_tasks: dict[str, dict] = {}
_tasks_lock = None  # Will use threading.Lock

import threading

_tasks_lock = threading.Lock()


class ReconService:
    """Manages reconnaissance execution and asset inventory."""

    def __init__(self) -> None:
        self.dns_analyzer = DNSAnalyzer()
        self.ssl_analyzer = SSLAnalyzer()
        self.tech_detector = TechDetector()
        self.header_analyzer = HeaderAnalyzer()

    # ------------------------------------------------------------------
    # Target authorization
    # ------------------------------------------------------------------

    def is_target_authorized(self, target: str) -> bool:
        """Return True if the target is in the authorized hosts list."""
        target = target.strip().lower()
        allowed = [h.strip().lower() for h in settings.assessment_allowed_hosts if h.strip()]
        return target in allowed

    # ------------------------------------------------------------------
    # Reconnaissance execution
    # ------------------------------------------------------------------

    def run_reconnaissance(self, target: str, owner_id: str) -> dict:
        """Run a full passive reconnaissance scan against an authorized target.

        Performs:
        1. DNS record resolution (A, AAAA, MX, TXT, NS, CNAME)
        2. SSL/TLS certificate analysis (if HTTPS/port 443)
        3. HTTP status and header analysis
        4. Passive web technology detection
        5. Asset inventory creation and relationship mapping

        Returns the recon result dictionary.
        """
        if not self.is_target_authorized(target):
            raise ValueError(
                f"Target '{target}' is not in the authorized targets list. "
                f"Allowed: {settings.assessment_allowed_hosts}"
            )

        # Resolve IP address
        ip_address = None
        try:
            ip_address = socket.gethostbyname(target)
        except Exception:
            ip_address = None

        # DNS analysis
        dns_records = self.dns_analyzer.analyze(target)

        # HTTP analysis
        http_status = None
        http_headers = {}
        http_findings = []
        try:
            url = f"http://{target}/"
            req = Request(url, headers={"User-Agent": "SHADOW-Recon-Bot/1.0"})
            with urlopen(req, timeout=settings.recon_http_timeout_seconds) as response:
                http_status = response.getcode()
                http_headers = dict(response.headers)
        except HTTPError as e:
            http_status = e.code
            http_headers = dict(e.headers) if hasattr(e, "headers") else {}
        except URLError as e:
            http_status = None
            http_headers = {}
        except Exception:
            http_status = None
            http_headers = {}

        header_analysis = self.header_analyzer.analyze(http_status, http_headers)
        http_findings = header_analysis["findings"]

        # SSL/TLS analysis (try port 443)
        ssl_cert = None
        try:
            ssl_cert = self.ssl_analyzer.analyze(target, 443)
        except Exception:
            ssl_cert = None

        # Technology detection
        body_snippet = None  # We don't read body to stay passive
        web_technologies = self.tech_detector.detect(
            http_headers, http_status, body_snippet
        )

        # Build the recon result
        result_data = {
            "target": target,
            "ip_address": ip_address,
            "dns_records": [
                {
                    "record_type": r.record_type.value,
                    "name": r.name,
                    "value": r.value,
                    "ttl": r.ttl,
                }
                for r in dns_records
            ],
            "ssl_certificate": (
                {
                    "domain": ssl_cert.domain,
                    "issuer": ssl_cert.issuer,
                    "subject": ssl_cert.subject,
                    "expiration_date": (
                        ssl_cert.expiration_date.isoformat()
                        if ssl_cert.expiration_date
                        else None
                    ),
                    "is_valid": ssl_cert.is_valid,
                    "days_until_expiry": ssl_cert.days_until_expiry,
                }
                if ssl_cert
                else None
            ),
            "web_technologies": [
                {
                    "name": t.name,
                    "version": t.version,
                    "confidence": t.confidence,
                    "evidence": t.evidence,
                }
                for t in web_technologies
            ],
            "http_status": http_status,
            "http_status_category": header_analysis["status_category"],
            "security_headers": header_analysis["security_headers"],
            "missing_security_headers": header_analysis["missing_headers"],
            "findings": http_findings,
            "owner_id": owner_id,
            "created_at": datetime.now(timezone.utc),
        }

        inserted_id = create_recon_result(result_data)

        # Update asset inventory
        self._update_asset_inventory(target, ip_address, owner_id, inserted_id, dns_records, ssl_cert, web_technologies)

        return {
            "id": str(inserted_id),
            "target": target,
            "ip_address": ip_address,
            "owner_id": owner_id,
            "created_at": result_data["created_at"],
            "dns_record_count": len(dns_records),
            "has_ssl": ssl_cert is not None,
            "technology_count": len(web_technologies),
            "http_status": http_status,
            "findings_count": len(http_findings),
        }

    def get_recon_result(self, result_id: str, owner_id: str) -> dict | None:
        """Get a recon result if owned by the user."""
        result = get_recon_result(result_id)
        if result is None:
            return None
        if result.get("owner_id") != owner_id:
            return None
        return self._recon_to_dict(result)

    def list_recon_results(self, owner_id: str) -> list[dict]:
        """List all recon results owned by a user."""
        results = get_recon_results_by_owner(owner_id)
        return [self._recon_to_dict(r) for r in results]

    # ------------------------------------------------------------------
    # Asset inventory
    # ------------------------------------------------------------------

    def _update_asset_inventory(
        self,
        target: str,
        ip_address: str | None,
        owner_id: str,
        result_id: str,
        dns_records: list,
        ssl_cert,
        web_technologies: list,
    ) -> None:
        """Create or update asset records and relationships from recon data."""
        now = datetime.now(timezone.utc)

        # Create domain asset
        domain_asset = {
            "name": target,
            "asset_type": AssetType.DOMAIN.value,
            "description": f"Discovered via reconnaissance of {target}",
            "owner_id": owner_id,
            "created_at": now,
            "updated_at": now,
        }
        domain_asset_id = create_asset(domain_asset)

        # Create IP asset if resolved
        ip_asset_id = None
        if ip_address:
            ip_asset = {
                "name": ip_address,
                "asset_type": AssetType.IP_ADDRESS.value,
                "description": f"Resolved IP for {target}",
                "owner_id": owner_id,
                "created_at": now,
                "updated_at": now,
            }
            ip_asset_id = create_asset(ip_asset)

            # Relationship: domain resolves to IP
            create_asset_relationship({
                "source_asset_id": str(domain_asset_id),
                "target_asset_id": str(ip_asset_id),
                "relationship_type": RelationshipType.RESOLVES_TO.value,
                "description": f"{target} resolves to {ip_address}",
                "created_at": now,
            })

        # SSL certificate asset
        cert_asset_id = None
        if ssl_cert:
            cert_asset = {
                "name": f"SSL Cert for {target}",
                "asset_type": AssetType.CERTIFICATE.value,
                "description": (
                    f"Issuer: {ssl_cert.issuer}, "
                    f"Subject: {ssl_cert.subject}, "
                    f"Valid: {ssl_cert.is_valid}"
                ),
                "owner_id": owner_id,
                "created_at": now,
                "updated_at": now,
            }
            cert_asset_id = create_asset(cert_asset)

            # Relationship: domain has certificate
            create_asset_relationship({
                "source_asset_id": str(domain_asset_id),
                "target_asset_id": str(cert_asset_id),
                "relationship_type": RelationshipType.HAS_CERTIFICATE.value,
                "description": f"{target} uses SSL certificate",
                "created_at": now,
            })

        # Service assets from web technologies
        for tech in web_technologies:
            tech_asset = {
                "name": tech.name,
                "asset_type": AssetType.SERVICE.value,
                "description": (
                    f"Detected web technology: {tech.name} "
                    f"(confidence: {tech.confidence})"
                ),
                "owner_id": owner_id,
                "created_at": now,
                "updated_at": now,
            }
            tech_asset_id = create_asset(tech_asset)

            # Relationship: domain runs service
            create_asset_relationship({
                "source_asset_id": str(domain_asset_id),
                "target_asset_id": str(tech_asset_id),
                "relationship_type": RelationshipType.RUNS_SERVICE.value,
                "description": f"{target} runs {tech.name}",
                "created_at": now,
            })

    def list_assets(self, owner_id: str) -> list[dict]:
        """List all assets owned by a user."""
        assets = get_assets_by_owner(owner_id)
        return assets

    def list_assets_by_type(self, owner_id: str, asset_type: AssetType) -> list[dict]:
        """List assets of a specific type."""
        assets = get_assets_by_type(owner_id, asset_type)
        return assets

    def get_asset_graph(self, owner_id: str) -> dict:
        """Build a graph representation of assets and relationships.

        Returns nodes and edges suitable for graph visualization.
        """
        assets = get_assets_by_owner(owner_id)

        nodes = []
        for asset in assets:
            nodes.append({
                "id": str(asset.get("_id", asset.get("id", ""))),
                "label": asset.get("name", "Unknown"),
                "type": asset.get("asset_type", "unknown"),
                "description": asset.get("description", ""),
            })

        edges = []
        for asset in assets:
            asset_id = str(asset.get("_id", asset.get("id", "")))
            relationships = get_asset_relationships(asset_id)
            for rel in relationships:
                edges.append({
                    "id": str(rel.get("_id", rel.get("id", ""))),
                    "source": rel.get("source_asset_id", ""),
                    "target": rel.get("target_asset_id", ""),
                    "label": rel.get("relationship_type", "related_to"),
                    "description": rel.get("description", ""),
                })

        return {"nodes": nodes, "edges": edges}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _recon_to_dict(self, doc: dict) -> dict:
        return {
            "id": str(doc.get("_id", doc.get("id", ""))),
            "target": doc.get("target", ""),
            "ip_address": doc.get("ip_address"),
            "dns_records": doc.get("dns_records", []),
            "ssl_certificate": doc.get("ssl_certificate"),
            "web_technologies": doc.get("web_technologies", []),
            "http_status": doc.get("http_status"),
            "http_status_category": doc.get("http_status_category"),
            "security_headers": doc.get("security_headers", {}),
            "missing_security_headers": doc.get("missing_security_headers", []),
            "findings": doc.get("findings", []),
            "owner_id": doc.get("owner_id", ""),
            "created_at": doc.get("created_at"),
        }


recon_service = ReconService()
