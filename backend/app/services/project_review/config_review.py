"""Defensive configuration review for uploaded project archives.

Inspects configuration files for common insecure defaults. Read-only:
never modifies files, never executes code.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Optional

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__",
    ".pytest_cache", "build", "dist", "coverage", ".next", "out",
    ".nuxt", "target", "bin", "obj", "vendor",
}

CONFIG_FILENAMES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    ".env", ".env.example", "config.json", "settings.json",
    "web.config", ".htaccess", "nginx.conf", "httpd.conf",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "settings.py", "config.py", "app.config", "web.config",
}

# Patterns indicating potentially insecure configuration
INSECURE_PATTERNS = [
    (r"debug\s*=\s*true", "Debug mode enabled", "high"),
    (r"DEBUG\s*=\s*True", "Debug mode enabled (Python)", "high"),
    (r"verify\s*=\s*false", "TLS certificate verification disabled", "high"),
    (r"verify_ssl\s*=\s*false", "SSL verification disabled", "high"),
    (r"ssl_verify\s*=\s*false", "SSL verification disabled", "high"),
    (r"cors\s*=\s*.*\*", "Overly permissive CORS (wildcard origin)", "medium"),
    (r"Access-Control-Allow-Origin\s*:\s*\*", "Wildcard CORS header", "medium"),
    (r"SECRET_KEY\s*=\s*['\"][^'\"]{1,8}['\"]", "Weak or short secret key", "medium"),
    (r"password\s*=\s*['\"][^'\"]+['\"]", "Hardcoded password in config", "high"),
    (r"api_key\s*=\s*['\"][^'\"]+['\"]", "Hardcoded API key in config", "high"),
    (r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]", "Allowed hosts wildcard (Django)", "high"),
    (r"x-powered-by", "X-Powered-By header disclosure", "low"),
    (r"server\s*=\s*['\"]0\.0\.0\.0['\"]", "Bound to all interfaces", "medium"),
    (r"host\s*=\s*['\"]0\.0\.0\.0['\"]", "Bound to all interfaces", "medium"),
]


@dataclass
class ConfigFinding:
    file: str
    line: int
    pattern: str
    severity: str
    description: str


@dataclass
class ConfigReviewResult:
    files_scanned: int = 0
    findings: list[ConfigFinding] = field(default_factory=list)
    risk_level: str = "low"  # low, medium, high, critical
    summary: str = ""


def _is_excluded(path_parts: list[str]) -> bool:
    return any(p in EXCLUDED_DIRS for p in path_parts)


def review_configs(temp_dir: str) -> ConfigReviewResult:
    """Scan configuration files for insecure settings.

    Returns findings only; no remediation is performed.
    """
    result = ConfigReviewResult()
    scanned = 0
    findings: list[ConfigFinding] = []

    for dirpath, dirnames, filenames in os.walk(temp_dir):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fname in filenames:
            base = fname.lower()
            if base not in CONFIG_FILENAMES and not base.endswith((".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".py", ".js", ".ts")):
                continue
            fpath = os.path.join(dirpath, fname)
            rel = os.path.relpath(fpath, temp_dir)
            if _is_excluded(rel.split(os.sep)):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            scanned += 1
            for idx, line in enumerate(lines, start=1):
                for pattern, description, severity in INSECURE_PATTERNS:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(ConfigFinding(
                            file=rel,
                            line=idx,
                            pattern=pattern,
                            severity=severity,
                            description=description,
                        ))

    result.files_scanned = scanned
    result.findings = findings

    critical = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    if critical >= 3:
        result.risk_level = "critical"
    elif critical >= 1:
        result.risk_level = "high"
    elif medium >= 3:
        result.risk_level = "medium"
    elif findings:
        result.risk_level = "low"
    else:
        result.risk_level = "none"

    result.summary = (
        f"Scanned {scanned} configuration file(s), found {len(findings)} "
        f"potential issue(s)."
    )
    return result


def config_review_to_dict(result: ConfigReviewResult) -> dict:
    return {
        "files_scanned": result.files_scanned,
        "findings": [
            {
                "file": f.file,
                "line": f.line,
                "pattern": f.pattern,
                "severity": f.severity,
                "description": f.description,
            }
            for f in result.findings
        ],
        "risk_level": result.risk_level,
        "summary": result.summary,
    }
