"""Passive web technology identification.

Identifies web technologies from supplied HTTP response metadata
(headers, status code, body hints) without sending any additional
requests or performing active fingerprinting.
"""

import re
from typing import Optional

from app.models.reconnaissance import WebTechnologyBase


class TechDetector:
    """Detects web technologies from HTTP response metadata."""

    # Server header -> technology mapping
    SERVER_SIGNATURES = {
        "nginx": ("Nginx", "high"),
        "apache": ("Apache HTTP Server", "high"),
        "microsoft-iis": ("Microsoft IIS", "high"),
        "iis": ("Microsoft IIS", "high"),
        "cloudflare": ("Cloudflare", "high"),
        "litespeed": ("LiteSpeed", "high"),
        "caddy": ("Caddy", "high"),
        "envoy": ("Envoy", "medium"),
        "haproxy": ("HAProxy", "medium"),
    }

    # X-Powered-By header -> technology
    POWERED_BY_SIGNATURES = {
        "php": ("PHP", "high"),
        "asp.net": ("ASP.NET", "high"),
        "express": ("Express.js", "high"),
        "nodejs": ("Node.js", "high"),
        "ruby": ("Ruby", "high"),
        "python": ("Python", "high"),
        "django": ("Django", "high"),
        "flask": ("Flask", "high"),
        "rails": ("Ruby on Rails", "high"),
        "laravel": ("Laravel", "high"),
        "symfony": ("Symfony", "high"),
        "codeigniter": ("CodeIgniter", "high"),
        "coldfusion": ("Adobe ColdFusion", "high"),
        "jboss": ("JBoss", "high"),
        "tomcat": ("Apache Tomcat", "high"),
    }

    # Common cookie / header patterns for CMS detection
    CMS_PATTERNS = {
        "wordpress": ("WordPress", "high"),
        "drupal": ("Drupal", "high"),
        "joomla": ("Joomla", "high"),
        "magento": ("Magento", "high"),
        "shopify": ("Shopify", "high"),
        "prestashop": ("PrestaShop", "high"),
    }

    # JavaScript framework hints (from headers like Via, etc.)
    JS_FRAMEWORK_PATTERNS = {
        "react": ("React", "medium"),
        "angular": ("Angular", "medium"),
        "vue": ("Vue.js", "medium"),
        "svelte": ("Svelte", "medium"),
    }

    def __init__(self) -> None:
        pass

    def detect(
        self,
        headers: dict[str, str],
        status_code: int | None = None,
        body_snippet: str | None = None,
    ) -> list[WebTechnologyBase]:
        """Detect technologies from HTTP response metadata.

        Args:
            headers: Lowercase HTTP response headers.
            status_code: HTTP status code.
            body_snippet: Optional small portion of response body.

        Returns:
            List of WebTechnologyBase objects.
        """
        technologies: list[WebTechnologyBase] = []
        seen: set[str] = set()

        # Server header
        server = headers.get("server", "")
        if server:
            tech = self._match_signature(server, self.SERVER_SIGNATURES, seen)
            if tech:
                technologies.append(tech)

        # X-Powered-By header
        powered_by = headers.get("x-powered-by", "")
        if powered_by:
            tech = self._match_signature(powered_by, self.POWERED_BY_SIGNATURES, seen)
            if tech:
                technologies.append(tech)

        # Via header (proxy/CDN hints)
        via = headers.get("via", "")
        if via:
            tech = self._match_signature(via, self.SERVER_SIGNATURES, seen)
            if tech:
                technologies.append(tech)

        # Set-Cookie hints (CMS session cookies)
        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            tech = self._match_signature(set_cookie, self.CMS_PATTERNS, seen)
            if tech:
                technologies.append(tech)

        # Body snippet hints (very limited, passive only)
        if body_snippet:
            tech = self._match_signature(body_snippet, self.JS_FRAMEWORK_PATTERNS, seen)
            if tech:
                technologies.append(tech)

        return technologies

    def _match_signature(
        self,
        text: str,
        signatures: dict[str, tuple[str, str]],
        seen: set[str],
    ) -> Optional[WebTechnologyBase]:
        """Match a text against signature patterns."""
        text_lower = text.lower()
        for key, (name, confidence_str) in signatures.items():
            if key in text_lower and name not in seen:
                seen.add(name)
                return WebTechnologyBase(
                    name=name,
                    version=None,
                    confidence=1.0 if confidence_str == "high" else 0.7,
                    evidence=f"Matched '{key}' in response metadata",
                )
        return None
