"""Dependency inventory for uploaded project archives.

Reads manifest files only (package.json, requirements.txt, pyproject.toml,
composer.json, pom.xml, build.gradle, *.csproj). Never invokes package
managers, never contacts registries, never installs anything.
"""

import os
from dataclasses import dataclass, field
from typing import Optional

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__",
    ".pytest_cache", "build", "dist", "coverage", ".next", "out",
    ".nuxt", "target", "bin", "obj", "vendor",
}


@dataclass
class Dependency:
    name: str
    version: str | None
    type: str  # "production", "development", "unknown"
    source_file: str


@dataclass
class InventoryResult:
    project_type: str
    manifest_files: list[str] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    total_count: int = 0
    production_count: int = 0
    development_count: int = 0
    unknown_count: int = 0
    notes: list[str] = field(default_factory=list)


def _is_excluded_path(path_parts: list[str]) -> bool:
    return any(p in EXCLUDED_DIRS for p in path_parts)


def collect_manifests(temp_dir: str) -> list[tuple[str, str]]:
    """Return list of (manifest_path, manifest_name) found in the archive.

    Skips excluded directories (node_modules, etc.).
    """
    manifests: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in __import__("os").walk(temp_dir):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fname in filenames:
            if fname in {
                "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                "tsconfig.json", "next.config.js", "next.config.mjs",
                "vue.config.js", "angular.json",
                "requirements.txt", "pyproject.toml", "setup.py", "Pipfile",
                "poetry.lock",
                "composer.json", "composer.lock",
                "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle",
            } or fname.endswith((".csproj", ".sln")):
                rel = os.path.relpath(os.path.join(dirpath, fname), temp_dir)
                if not _is_excluded_path(rel.split(os.sep)):
                    manifests.append((os.path.join(dirpath, fname), rel))
    return manifests


def parse_package_json(text: str) -> list[Dependency]:
    import json
    try:
        data = json.loads(text)
    except Exception:
        return []
    deps: list[Dependency] = []
    for section, dep_type in (
        ("dependencies", "production"),
        ("devDependencies", "development"),
        ("peerDependencies", "unknown"),
    ):
        for name, ver in (data.get(section) or {}).items():
            deps.append(Dependency(name=name, version=str(ver), type=dep_type, source_file="package.json"))
    return deps


def parse_requirements_txt(text: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Strip environment markers
        line = line.split(";")[0].strip()
        # Split on ==, >=, <=, ~=, !=, >
        for sep in ("==", ">=", "<=", "~=", "!=", ">", "<"):
            if sep in line:
                name, _, ver = line.partition(sep)
                deps.append(Dependency(name=name.strip(), version=ver.strip() or None,
                                       type="production", source_file="requirements.txt"))
                break
        else:
            deps.append(Dependency(name=line, version=None, type="production", source_file="requirements.txt"))
    return deps


def parse_pyproject_toml(text: str) -> list[Dependency]:
    deps: list[Dependency] = []
    # Minimal TOML-ish parsing without tomllib dependencies on older Pythons.
    # Look for [project.dependencies] and [tool.poetry.dependencies] sections.
    current_section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1]
            continue
        if "=" in line and current_section in (
            "project.dependencies",
            "tool.poetry.dependencies",
            "dev-packages",
            "packages",
        ):
            name, _, ver = line.partition("=")
            name = name.strip().strip('"').strip("'")
            ver = ver.strip().strip('"').strip(" ")
            if ver.startswith(("{", "[", "(")):
                ver = None
            deps.append(Dependency(name=name, version=ver or None,
                                   type="production", source_file="pyproject.toml"))
    return deps


def parse_composer_json(text: str) -> list[Dependency]:
    import json
    try:
        data = json.loads(text)
    except Exception:
        return []
    deps: list[Dependency] = []
    for section, dep_type in (("require", "production"), ("require-dev", "development")):
        for name, ver in (data.get(section) or {}).items():
            deps.append(Dependency(name=name, version=str(ver), type=dep_type, source_file="composer.json"))
    return deps


def parse_pom_xml(text: str) -> list[Dependency]:
    import re
    deps: list[Dependency] = []
    # Very lightweight dependency extraction from Maven POM
    for block in re.findall(r"<dependency>.*?</dependency>", text, flags=re.DOTALL):
        m_group = re.search(r"<groupId>(.*?)</groupId>", block)
        m_art = re.search(r"<artifactId>(.*?)</artifactId>", block)
        m_ver = re.search(r"<version>(.*?)</version>", block)
        if m_group and m_art:
            name = f"{m_group.group(1).strip()}:{m_art.group(1).strip()}"
            version = m_ver.group(1).strip() if m_ver else None
            deps.append(Dependency(name=name, version=version, type="production", source_file="pom.xml"))
    return deps


def parse_build_gradle(text: str) -> list[Dependency]:
    import re
    deps: list[Dependency] = []
    for m in re.finditer(r"implementation\s+['\"]([^'\"]+)['\"]|api\s+['\"]([^'\"]+)['\"]|compile\s+['\"]([^'\"]+)['\"]", text):
        coord = m.group(1) or m.group(2) or m.group(3)
        if ":" in coord:
            name, _, version = coord.partition(":")
        else:
            name, version = coord, None
        deps.append(Dependency(name=name.strip(), version=version, type="production", source_file="build.gradle"))
    return deps


def parse_csproj(text: str) -> list[Dependency]:
    import re
    deps: list[Dependency] = []
    for m in re.finditer(r'<PackageReference\s+Include\s*=\s*["\']([^"\']+)["\']\s+Version\s*=\s*["\']([^"\']+)["\']', text):
        deps.append(Dependency(name=m.group(1).strip(), version=m.group(2).strip(),
                               type="production", source_file="*.csproj"))
    return deps


def build_inventory(temp_dir: str, project_type: str = "unknown") -> InventoryResult:
    """Build a dependency inventory from manifest files in the archive."""
    manifests = collect_manifests(temp_dir)
    result = InventoryResult(project_type=project_type,
                             manifest_files=[m[1] for m in manifests])

    for fpath, rel in manifests:
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue

        base = rel.rsplit("/", 1)[-1]
        parsed: list[Dependency] = []

        if base == "package.json":
            parsed = parse_package_json(text)
        elif base == "requirements.txt":
            parsed = parse_requirements_txt(text)
        elif base == "pyproject.toml":
            parsed = parse_pyproject_toml(text)
        elif base == "composer.json":
            parsed = parse_composer_json(text)
        elif base == "pom.xml":
            parsed = parse_pom_xml(text)
        elif base in ("build.gradle", "build.gradle.kts"):
            parsed = parse_build_gradle(text)
        elif base.endswith(".csproj"):
            parsed = parse_csproj(text)

        for dep in parsed:
            dep.source_file = rel
            result.dependencies.append(dep)

    result.total_count = len(result.dependencies)
    result.production_count = sum(1 for d in result.dependencies if d.type == "production")
    result.development_count = sum(1 for d in result.dependencies if d.type == "development")
    result.unknown_count = sum(1 for d in result.dependencies if d.type == "unknown")

    if not result.manifest_files:
        result.notes.append("No dependency manifest files found.")
    if result.total_count == 0:
        result.notes.append("No dependencies declared in manifests.")

    return result


def inventory_to_dict(result: InventoryResult) -> dict:
    return {
        "project_type": result.project_type,
        "manifest_files": result.manifest_files,
        "dependencies": [
            {"name": d.name, "version": d.version, "type": d.type, "source_file": d.source_file}
            for d in result.dependencies
        ],
        "total_count": result.total_count,
        "production_count": result.production_count,
        "development_count": result.development_count,
        "unknown_count": result.unknown_count,
        "notes": result.notes,
    }
