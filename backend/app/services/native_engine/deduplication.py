"""Deterministic finding deduplication for native passive analysis."""

import hashlib
from typing import Any


class FindingDeduplicator:
    """Computes stable fingerprints and merges duplicate findings."""

    def fingerprint(self, finding: dict[str, Any]) -> str:
        key_parts = [
            str(finding.get("category", "")).lower().strip(),
            str(finding.get("title", "")).lower().strip(),
            str(finding.get("affected_component", "")).lower().strip(),
        ]
        raw = "|".join(key_parts)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def deduplicate(self, findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        """Return (unique_findings, duplicate_count)."""
        seen: dict[str, dict[str, Any]] = {}
        duplicates = 0
        for item in findings:
            fp = self.fingerprint(item)
            if fp in seen:
                duplicates += 1
                existing = seen[fp]
                existing["occurrences"] = existing.get("occurrences", 1) + 1
                continue
            copy = dict(item)
            copy["fingerprint"] = fp
            copy["occurrences"] = 1
            seen[fp] = copy
        return list(seen.values()), duplicates


deduplicator = FindingDeduplicator()
