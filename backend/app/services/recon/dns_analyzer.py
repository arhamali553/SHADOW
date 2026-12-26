"""DNS record analyzer using dnspython.

Performs passive DNS lookups for A, AAAA, MX, TXT, NS, and CNAME records
against authorized targets only. No zone transfers, no brute-force
enumeration, no active probing beyond standard DNS queries.
"""

import dns.resolver
import dns.exception

from app.core.config import settings
from app.models.reconnaissance import RecordType, DNSRecordBase


class DNSAnalyzer:
    """Analyzes DNS records for a target domain."""

    SUPPORTED_TYPES = [
        RecordType.A,
        RecordType.AAAA,
        RecordType.MX,
        RecordType.TXT,
        RecordType.NS,
        RecordType.CNAME,
    ]

    def __init__(self, timeout: int | None = None) -> None:
        self.timeout = timeout or settings.recon_dns_timeout_seconds
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = self.timeout
        self.resolver.lifetime = self.timeout

    def analyze(self, domain: str) -> list[DNSRecordBase]:
        """Resolve DNS records for the given domain.

        Returns a list of DNSRecordBase objects. Failed lookups for a
        particular record type are silently skipped.
        """
        records: list[DNSRecordBase] = []

        for record_type in self.SUPPORTED_TYPES:
            try:
                answers = self.resolver.resolve(domain, record_type.value)
                for rdata in answers:
                    value = str(rdata)
                    # For MX records, include preference in value
                    if record_type == RecordType.MX:
                        value = f"{rdata.preference} {rdata.exchange}"
                    records.append(
                        DNSRecordBase(
                            record_type=record_type,
                            name=domain,
                            value=value,
                            ttl=None,  # dnspython doesn't easily expose TTL per record
                        )
                    )
            except (dns.exception.DNSException, Exception):
                # Silently skip record types that don't exist or fail
                continue

        return records
