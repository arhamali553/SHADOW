"""Data models for reconnaissance and asset inventory.

Models cover:
- Assets: authorized domains, addresses, certificates, services
- DNS records: A, AAAA, MX, TXT, NS, CNAME
- SSL/TLS certificates: issuer, subject, expiration, validity
- Web technologies: passive identification from HTTP metadata
- Asset relationships: graph-based edges for visualization
"""

from datetime import datetime
from enum import Enum
from ipaddress import ip_address
from pydantic import BaseModel, Field, field_validator


class RecordType(str, Enum):
    A = "A"
    AAAA = "AAAA"
    MX = "MX"
    TXT = "TXT"
    NS = "NS"
    CNAME = "CNAME"


class AssetType(str, Enum):
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    CERTIFICATE = "certificate"
    SERVICE = "service"


class RelationshipType(str, Enum):
    RESOLVES_TO = "resolves_to"
    HAS_CERTIFICATE = "has_certificate"
    RUNS_SERVICE = "runs_service"
    SUBDOMAIN_OF = "subdomain_of"


# ---------------------------------------------------------------------------
# DNS Record models
# ---------------------------------------------------------------------------

class DNSRecordBase(BaseModel):
    record_type: RecordType
    name: str = Field(..., min_length=1, max_length=253)
    value: str = Field(..., min_length=1, max_length=1024)
    ttl: int | None = Field(default=None, ge=0)


class DNSRecordCreate(DNSRecordBase):
    """Payload for creating a DNS record."""


class DNSRecordResponse(DNSRecordBase):
    """API response model for a DNS record."""

    id: str
    asset_id: str
    discovered_at: datetime


# ---------------------------------------------------------------------------
# SSL/TLS Certificate models
# ---------------------------------------------------------------------------

class SSLCertificateBase(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    issuer: str = Field(default="", max_length=500)
    subject: str = Field(default="", max_length=500)
    expiration_date: datetime | None = None
    is_valid: bool = False
    days_until_expiry: int | None = None


class SSLCertificateCreate(SSLCertificateBase):
    """Payload for creating an SSL certificate record."""


class SSLCertificateResponse(SSLCertificateBase):
    """API response model for an SSL certificate."""

    id: str
    asset_id: str
    discovered_at: datetime


# ---------------------------------------------------------------------------
# Web Technology models
# ---------------------------------------------------------------------------

class WebTechnologyBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    version: str | None = Field(default=None, max_length=50)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence: str = Field(default="", max_length=500)


class WebTechnologyCreate(WebTechnologyBase):
    """Payload for creating a web technology record."""


class WebTechnologyResponse(WebTechnologyBase):
    """API response model for a web technology."""

    id: str
    asset_id: str
    discovered_at: datetime


# ---------------------------------------------------------------------------
# Asset models
# ---------------------------------------------------------------------------

class AssetBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=253)
    asset_type: AssetType
    description: str = Field(default="", max_length=500)
    owner_id: str


class AssetCreate(AssetBase):
    """Payload for creating a new asset."""


class AssetResponse(AssetBase):
    """API response model for an asset."""

    id: str
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Asset Relationship models
# ---------------------------------------------------------------------------

class AssetRelationshipBase(BaseModel):
    source_asset_id: str = Field(..., min_length=1)
    target_asset_id: str = Field(..., min_length=1)
    relationship_type: RelationshipType
    description: str = Field(default="", max_length=500)


class AssetRelationshipCreate(AssetRelationshipBase):
    """Payload for creating an asset relationship."""


class AssetRelationshipResponse(AssetRelationshipBase):
    """API response model for an asset relationship."""

    id: str
    created_at: datetime


# ---------------------------------------------------------------------------
# Reconnaissance result models
# ---------------------------------------------------------------------------

class ReconResultBase(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    dns_records: list[DNSRecordBase] = Field(default_factory=list)
    ssl_certificate: SSLCertificateBase | None = None
    web_technologies: list[WebTechnologyBase] = Field(default_factory=list)
    http_status: int | None = None
    security_headers: dict[str, str] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=1000)


class ReconResultCreate(ReconResultBase):
    """Payload for creating a reconnaissance result."""


class ReconResultResponse(ReconResultBase):
    """API response model for a reconnaissance result."""

    id: str
    owner_id: str
    created_at: datetime
