"""SSL/TLS certificate analyzer.

Retrieves and parses SSL/TLS certificates from authorized targets using
only the Python standard library (ssl, socket). No active scanning,
no certificate brute-forcing, no unauthorized connections.
"""

import ssl
import socket
from datetime import datetime, timezone

from app.core.config import settings
from app.models.reconnaissance import SSLCertificateBase


class SSLAnalyzer:
    """Analyzes SSL/TLS certificates for a target host."""

    def __init__(self, timeout: int | None = None) -> None:
        self.timeout = timeout or settings.recon_ssl_timeout_seconds

    def analyze(self, host: str, port: int = 443) -> SSLCertificateBase | None:
        """Retrieve and parse the SSL/TLS certificate for host:port.

        Returns an SSLCertificateBase with issuer, subject, expiration,
        validity status, and days until expiry. Returns None if the
        connection fails or no certificate is presented.
        """
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
        except Exception:
            return None

        if not cert:
            return None

        # Parse issuer and subject from the certificate
        issuer = self._format_name(cert.get("issuer", ()))
        subject = self._format_name(cert.get("subject", ()))

        # Parse expiration date
        not_after = cert.get("notAfter")
        expiration_date = None
        days_until_expiry = None
        is_valid = False

        if not_after:
            try:
                # notAfter format: 'Jan  5 12:00:00 2027 GMT'
                expiration_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiration_date = expiration_date.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                delta = expiration_date - now
                days_until_expiry = delta.days
                is_valid = delta.total_seconds() > 0
            except ValueError:
                expiration_date = None

        return SSLCertificateBase(
            domain=host,
            issuer=issuer,
            subject=subject,
            expiration_date=expiration_date,
            is_valid=is_valid,
            days_until_expiry=days_until_expiry,
        )

    def _format_name(self, name_tuple) -> str:
        """Convert an X.509 name tuple to a readable string."""
        parts = []
        for rdn in name_tuple:
            for key, value in rdn:
                parts.append(f"{key}={value}")
        return ", ".join(parts) if parts else ""
