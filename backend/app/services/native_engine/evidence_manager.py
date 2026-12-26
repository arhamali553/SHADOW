"""Sensitive evidence redaction utilities for native passive analysis."""

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}

_SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "auth",
    "code",
    "jwt",
}

_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token)(\s*[:=]\s*['\"]?)([^'\"\s&,;]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]


class EvidenceManager:
    """Redacts secrets, tokens, cookie values, and PII from evidence."""

    def redact_text(self, value: str) -> str:
        if not value:
            return ""
        text = str(value)
        for pattern, replacement in _PATTERNS:
            text = pattern.sub(replacement, text)
        return text

    def redact_url(self, url: str) -> str:
        if not url:
            return ""
        parts = urlsplit(url)
        if not parts.query:
            return self.redact_text(url)
        redacted_pairs = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k.lower() in _SENSITIVE_QUERY_KEYS:
                redacted_pairs.append((k, REDACTED))
            else:
                redacted_pairs.append((k, self.redact_text(v)))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(redacted_pairs), ""))

    def redact_cookie_header(self, raw_cookie: str) -> str:
        """Preserve cookie name and attributes while redacting the value."""
        if not raw_cookie:
            return ""
        segments = [s.strip() for s in raw_cookie.split(";") if s.strip()]
        if not segments:
            return ""
        first = segments[0]
        if "=" in first:
            name = first.split("=", 1)[0].strip()
            segments[0] = f"{name}={REDACTED}"
        else:
            segments[0] = REDACTED
        return "; ".join(segments)

    def redact_headers(self, headers: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for k, v in (headers or {}).items():
            key_lower = k.lower().strip()
            if key_lower == "set-cookie":
                if isinstance(v, list):
                    result[k] = [self.redact_cookie_header(str(item)) for item in v]
                else:
                    result[k] = self.redact_cookie_header(str(v))
            elif key_lower in _SENSITIVE_HEADERS:
                result[k] = REDACTED
            elif isinstance(v, list):
                result[k] = [self.redact_text(str(item)) for item in v]
            else:
                result[k] = self.redact_text(str(v))
        return result


evidence_manager = EvidenceManager()
