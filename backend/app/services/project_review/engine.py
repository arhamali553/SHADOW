"""Project review orchestration engine.

Coordinates archive validation, project detection, structure exploration,
dependency inventory, configuration review, and quality review. Read-only
and offline: no code execution, no network, no package manager use.
"""

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.services.project_review.archive import ArchiveInfo, validate_and_extract, cleanup_temp_dir
from app.services.project_review.detector import detect_project_type, describe_type, DetectionResult
from app.services.project_review.dependencies import build_inventory, inventory_to_dict
from app.services.project_review.structure import explore_structure, tree_to_dict
from app.services.project_review.config_review import review_configs, config_review_to_dict
from app.services.project_review.quality import review_quality, quality_to_dict


@dataclass
class ReviewResult:
    archive: ArchiveInfo
    detection: DetectionResult
    structure: object
    dependencies: object
    config_review: object
    quality: object
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return {
            "archive": {
                "name": self.archive.name,
                "size": self.archive.size,
                "file_count": self.archive.file_count,
                "extracted_size": self.archive.extracted_size,
            },
            "project_detection": {
                "project_type": self.detection.project_type,
                "description": self.detection.description,
                "confidence": self.detection.confidence,
                "signals": self.detection.signals,
            },
            "structure": tree_to_dict(self.structure.tree) if self.structure.tree else None,
            "structure_summary": {
                "file_count": self.structure.file_count,
                "directory_count": self.structure.directory_count,
                "total_size": self.structure.total_size,
                "max_depth": self.structure.max_depth,
                "top_level": self.structure.top_level,
                "excluded_dirs": self.structure.excluded_dirs,
            },
            "dependencies": inventory_to_dict(self.dependencies),
            "config_review": config_review_to_dict(self.config_review),
            "quality": quality_to_dict(self.quality),
            "created_at": self.created_at,
        }


class ProjectReviewEngine:
    """Runs the full offline review pipeline on a validated archive."""

    def review(self, archive: ArchiveInfo) -> ReviewResult:
        names = [e["name"] for e in archive.entries]

        # Read manifest contents for detection (manifests only, never execute)
        manifest_contents: dict[str, str] = {}
        for dirpath, dirnames, filenames in os.walk(archive.temp_dir):
            dirnames[:] = [d for d in dirnames if d not in {
                "node_modules", ".venv", "venv", ".git", "__pycache__",
                ".pytest_cache", "build", "dist", "coverage", ".next", "out",
                ".nuxt", "target", "bin", "obj", "vendor",
            }]
            for fname in filenames:
                base = fname.lower()
                if base in {
                    "package.json", "requirements.txt", "pyproject.toml",
                    "setup.py", "composer.json", "pom.xml",
                    "build.gradle", "build.gradle.kts",
                } or base.endswith((".csproj", ".sln")):
                    fpath = os.path.join(dirpath, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                            rel = os.path.relpath(fpath, archive.temp_dir)
                            manifest_contents[rel] = fh.read()
                    except OSError:
                        pass

        detection = detect_project_type(names, manifest_contents)
        detection_result = DetectionResult(
            project_type=detection,
            description=describe_type(detection),
            confidence="high" if detection != "unknown" else "low",
            signals=[f"{detection}: {describe_type(detection)}"],
        )

        structure = explore_structure(archive.temp_dir, archive.name)
        dependencies = build_inventory(archive.temp_dir, detection)
        config_review = review_configs(archive.temp_dir)
        quality = review_quality(archive.temp_dir)

        return ReviewResult(
            archive=archive,
            detection=detection_result,
            structure=structure,
            dependencies=dependencies,
            config_review=config_review,
            quality=quality,
        )

    def cleanup(self, archive: ArchiveInfo) -> None:
        cleanup_temp_dir(archive.temp_dir)


review_engine = ProjectReviewEngine()
