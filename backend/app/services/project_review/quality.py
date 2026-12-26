"""Project quality review for uploaded archives.

Read-only inspection of code-quality signals: file counts, size, presence
of README/LICENSE, manifest freshness, etc. Never executes code.
"""

import os
from dataclasses import dataclass, field
from typing import Optional

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__",
    ".pytest_cache", "build", "dist", "coverage", ".next", "out",
    ".nuxt", "target", "bin", "obj", "vendor",
}

QUALITY_FILES = ("readme.md", "readme.txt", "license", "license.txt", "contributing.md", ".gitignore")


@dataclass
class QualityResult:
    file_count: int = 0
    directory_count: int = 0
    total_size: int = 0
    has_readme: bool = False
    has_license: bool = False
    has_gitignore: bool = False
    largest_files: list[dict] = field(default_factory=list)
    score: int = 0
    summary: str = ""


def review_quality(temp_dir: str) -> QualityResult:
    """Inspect archive structure for basic quality signals."""
    result = QualityResult()
    file_sizes: list[tuple[str, int]] = []

    for dirpath, dirnames, filenames in os.walk(temp_dir):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                fsize = os.path.getsize(fpath)
            except OSError:
                fsize = 0
            result.file_count += 1
            result.total_size += fsize
            rel = os.path.relpath(fpath, temp_dir)
            file_sizes.append((rel, fsize))

            base = fname.lower()
            if base in QUALITY_FILES:
                if base.startswith("readme"):
                    result.has_readme = True
                elif base.startswith("license"):
                    result.has_license = True
                elif base.startswith(".gitignore"):
                    result.has_gitignore = True

    result.directory_count = sum(
        1 for _ in __import__("os").walk(temp_dir)
    ) - 1  # subtract root

    file_sizes.sort(key=lambda x: x[1], reverse=True)
    result.largest_files = [
        {"path": p, "size": s} for p, s in file_sizes[:10]
    ]

    score = 0
    if result.has_readme:
        score += 30
    if result.has_license:
        score += 30
    if result.has_gitignore:
        score += 20
    if result.file_count > 0:
        score += 20
    result.score = min(score, 100)

    result.summary = (
        f"{result.file_count} file(s), {result.directory_count} directory(ies), "
        f"{result.total_size / 1024 / 1024:.2f} MB total."
    )
    return result


def quality_to_dict(result: QualityResult) -> dict:
    return {
        "file_count": result.file_count,
        "directory_count": result.directory_count,
        "total_size": result.total_size,
        "has_readme": result.has_readme,
        "has_license": result.has_license,
        "has_gitignore": result.has_gitignore,
        "largest_files": result.largest_files,
        "score": result.score,
        "summary": result.summary,
    }
