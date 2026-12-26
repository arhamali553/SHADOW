"""Project type detection for uploaded archives.

Reads file names and manifest contents only. Never executes any code,
installs packages, or contacts registries.
"""

from dataclasses import dataclass
from typing import Optional

PROJECT_TYPES = (
    "html", "css", "javascript", "typescript",
    "react", "nextjs", "vue", "angular",
    "python", "fastapi", "flask", "django",
    "php", "laravel", "node", "express",
    "java", "spring", "csharp", "dotnet",
    "unknown",
)

# Manifest filenames -> (project_type, sub_type hint)
MANIFEST_MAP = {
    "package.json": ("node", None),
    "package-lock.json": ("node", None),
    "yarn.lock": ("node", None),
    "pnpm-lock.yaml": ("node", None),
    "tsconfig.json": ("typescript", None),
    "next.config.js": ("nextjs", None),
    "next.config.mjs": ("nextjs", None),
    "vue.config.js": ("vue", None),
    "angular.json": ("angular", None),
    "requirements.txt": ("python", None),
    "pyproject.toml": ("python", None),
    "setup.py": ("python", None),
    "Pipfile": ("python", None),
    "poetry.lock": ("python", None),
    "composer.json": ("php", None),
    "composer.lock": ("php", None),
    "pom.xml": ("java", None),
    "build.gradle": ("java", None),
    "build.gradle.kts": ("java", None),
    "settings.gradle": ("java", None),
    "*.csproj": ("csharp", None),
    "*.sln": ("csharp", None),
}

FRAMEWORK_HINTS = {
    "fastapi": ["fastapi"],
    "flask": ["flask"],
    "django": ["django"],
    "laravel": ["laravel", "illuminate"],
    "express": ["express"],
    "spring": ["spring-boot", "spring-core", "spring-context"],
    "react": ["react"],
    "nextjs": ["next"],
    "vue": ["vue"],
    "angular": ["@angular/core"],
}


def _manifest_key(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    for pattern in MANIFEST_MAP:
        if pattern.startswith("*."):
            ext = pattern[2:]
            if base.endswith(ext):
                return base
        if base == pattern:
            return pattern
    return ""


def detect_project_type(names: list[str], manifest_contents: dict[str, str]) -> str:
    """Detect the primary project type from file names and manifest content.

    Returns one of PROJECT_TYPES or "unknown". Never executes code.
    """
    score: dict[str, int] = {t: 0 for t in PROJECT_TYPES}

    # Direct filename signals
    html_names = [n for n in names if n.lower().endswith((".html", ".htm"))]
    css_names = [n for n in names if n.lower().endswith(".css")]
    js_names = [n for n in names if n.lower().endswith(".js")]
    ts_names = [n for n in names if n.lower().endswith(".ts")]
    py_names = [n for n in names if n.lower().endswith(".py")]
    php_names = [n for n in names if n.lower().endswith(".php")]
    java_names = [n for n in names if n.lower().endswith(".java")]
    cs_names = [n for n in names if n.lower().endswith(".cs")]

    if html_names:
        score["html"] += len(html_names)
    if css_names:
        score["css"] += len(css_names)
    if js_names:
        score["javascript"] += len(js_names)
    if ts_names:
        score["typescript"] += len(ts_names)
    if py_names:
        score["python"] += len(py_names)
    if php_names:
        score["php"] += len(php_names)
    if java_names:
        score["java"] += len(java_names)
    if cs_names:
        score["csharp"] += len(cs_names)

    # Manifest signals
    for name in names:
        key = _manifest_key(name)
        if not key:
            continue
        ptype, _ = MANIFEST_MAP[key]
        score[ptype] += 2
        content = (manifest_contents.get(name) or "").lower()
        for framework, keywords in FRAMEWORK_HINTS.items():
            if any(kw in content for kw in keywords):
                score[framework] += 5

    # Special-case framework refinement
    if score["python"] > 0:
        content = " ".join(
            manifest_contents.get(n, "").lower() for n in names if n.endswith(("requirements.txt", "pyproject.toml", "setup.py"))
        )
        if "fastapi" in content:
            score["fastapi"] += 5
        if "flask" in content:
            score["flask"] += 5
        if "django" in content:
            score["django"] += 5

    if score["java"] > 0:
        content = " ".join(
            manifest_contents.get(n, "").lower() for n in names
            if n.endswith(("pom.xml", "build.gradle", "build.gradle.kts"))
        )
        if "spring" in content:
            score["spring"] += 5

    if score["php"] > 0:
        content = " ".join(
            manifest_contents.get(n, "").lower() for n in names if n.endswith("composer.json")
        )
        if "laravel" in content or "illuminate" in content:
            score["laravel"] += 5

    if score["node"] > 0:
        content = " ".join(
            manifest_contents.get(n, "").lower() for n in names if n.endswith("package.json")
        )
        if "react" in content:
            score["react"] += 5
        if "next" in content:
            score["nextjs"] += 5
        if '"vue"' in content or "vue" in content:
            score["vue"] += 5
        if "@angular/core" in content:
            score["angular"] += 5
        if "express" in content:
            score["express"] += 5

    if score["csharp"] > 0:
        score["dotnet"] += 1

    best = max(score, key=score.get)
    return best if score[best] > 0 else "unknown"


def describe_type(project_type: str) -> str:
    descriptions = {
        "html": "Static HTML / CSS site",
        "css": "Stylesheet project",
        "javascript": "JavaScript project",
        "typescript": "TypeScript project",
        "react": "React application",
        "nextjs": "Next.js application",
        "vue": "Vue.js application",
        "angular": "Angular application",
        "python": "Python project",
        "fastapi": "FastAPI application",
        "flask": "Flask application",
        "django": "Django application",
        "php": "PHP project",
        "laravel": "Laravel application",
        "node": "Node.js project",
        "express": "Express.js application",
        "java": "Java project",
        "spring": "Spring application",
        "csharp": "C# / .NET project",
        "dotnet": ".NET project",
        "unknown": "Unknown project type",
    }
    return descriptions.get(project_type, "Unknown project type")


@dataclass
class DetectionResult:
    project_type: str
    description: str
    confidence: str  # low, medium, high
    signals: list[str]