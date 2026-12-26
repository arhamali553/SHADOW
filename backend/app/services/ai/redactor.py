"""Sensitive data redaction for AI provider requests.

Removes or redacts credentials, API keys, tokens, passwords, and
other sensitive information before sending data to external AI
providers. Prevents accidental secret leakage.
"""

import re
from typing import Optional

# Patterns for sensitive data detection
SENSITIVE_PATTERNS = [
    # API keys (common formats)
    (r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9\-_]{10,}", "<REDACTED_API_KEY>"),
    # AWS access keys
    (r"AKIA[0-9A-Z]{16}", "<REDACTED_AWS_KEY>"),
    # GitHub tokens
    (r"ghp_[0-9a-zA-Z]{36}", "<REDACTED_GITHUB_TOKEN>"),
    # Generic tokens
    (r"(?i)(token|bearer|auth)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9\-_\.]{10,}", "<REDACTED_TOKEN>"),
    # Passwords
    (r"(?i)(password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?[^\s\"']{4,}", "<REDACTED_PASSWORD>"),
    # Private keys
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "<REDACTED_PRIVATE_KEY>"),
    # JWT tokens
    (r"eyJ[A-Za-z0-9_\-]*\.eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*", "<REDACTED_JWT>"),
    # Email addresses (partial redaction)
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "<REDACTED_EMAIL>"),
    # IP addresses (keep first two octets)
    (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "<REDACTED_IP>"),
    # Connection strings
    (r"(?i)(mongodb|postgres|mysql|redis)://[^\s\"'<>]+", "<REDACTED_CONNECTION_STRING>"),
    # Authorization headers
    (r"(?i)authorization:\s*[^\s]+", "Authorization: <REDACTED>"),
    # Cookie headers
    (r"(?i)cookie:\s*[^\s]+", "Cookie: <REDACTED>"),
]


class DataRedactor:
    """Redacts sensitive information from text before sending to AI providers."""

    def __init__(self) -> None:
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), replacement)
            for pattern, replacement in SENSITIVE_PATTERNS
        ]

    def redact(self, text: str) -> tuple[str, list[str]]:
        """Redact sensitive information from text.

        Returns:
            Tuple of (redacted_text, list_of_redacted_field_types).
        """
        if not text:
            return text, []

        redacted = text
        redacted_fields = []

        for pattern, replacement in self.compiled_patterns:
            matches = pattern.findall(redacted)
            if matches:
                redacted = pattern.sub(replacement, redacted)
                # Extract field type from replacement tag
                field_type = replacement.strip("<>").split("_")[0] if "_" in replacement else replacement.strip("<>")
                redacted_fields.append(field_type)

        # Deduplicate field types
        redacted_fields = list(set(redacted_fields))

        return redacted, redacted_fields

    def redact_dict(self, data: dict) -> tuple[dict, list[str]]:
        """Redact sensitive information from all string values in a dict.

        Returns:
            Tuple of (redacted_dict, list_of_redacted_field_types).
        """
        if not isinstance(data, dict):
            return data, []

        redacted_dict = {}
        all_redacted_fields = []

        for key, value in data.items():
            if isinstance(value, str):
                redacted_value, fields = self.redact(value)
                redacted_dict[key] = redacted_value
                all_redacted_fields.extend(fields)
            elif isinstance(value, dict):
                redacted_value, fields = self.redact_dict(value)
                redacted_dict[key] = redacted_value
                all_redacted_fields.extend(fields)
            elif isinstance(value, list):
                redacted_list = []
                for item in value:
                    if isinstance(item, str):
                        r_item, fields = self.redact(item)
                        redacted_list.append(r_item)
                        all_redacted_fields.extend(fields)
                    elif isinstance(item, dict):
                        r_item, fields = self.redact_dict(item)
                        redacted_list.append(r_item)
                        all_redacted_fields.extend(fields)
                    else:
                        redacted_list.append(item)
                redacted_dict[key] = redacted_list
            else:
                redacted_dict[key] = value

        return redacted_dict, list(set(all_redacted_fields))


# Module-level redactor instance
redactor = DataRedactor()
