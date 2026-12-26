"""Secure ZIP archive validation and extraction for untrusted uploads.

All validation happens on the backend. Uploaded archives are treated as
untrusted input. No code is executed, no dependencies are installed, no
network requests are made based on archive contents.
"""

import io
import re
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------------------
# Default limits
# ---------------------------------------------------------------------------

MAX_ZIP_SIZE = 50 * 1024 * 1024          # 50 MB
MAX_EXTRACTED_SIZE = 200 * 1024 * 1024   # 200 MB
MAX_FILE_COUNT = 5000
MAX_INDIVIDUAL_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
PROCESSING_TIMEOUT_SECONDS = 300

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__",
    ".pytest_cache", "build", "dist", "coverage",
}

ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


class ArchiveError(ValueError):
    """Raised when an archive fails validation."""


@dataclass
class ArchiveInfo:
    """Validated archive metadata."""

    name: str
    size: int
    file_count: int
    extracted_size: int
    temp_dir: str
    entries: list[dict]


def validate_zip_signature(data: bytes) -> None:
    """Reject files that are not ZIP archives by signature."""
    if not data.startswith(ZIP_SIGNATURES):
        raise ArchiveError("Invalid ZIP signature: file is not a valid ZIP archive")


def is_excluded(path_parts: list[str]) -> bool:
    return any(part in EXCLUDED_DIRS for part in path_parts)


def validate_and_extract(
    data: bytes,
    filename: str,
    max_zip_size: int = MAX_ZIP_SIZE,
    max_extracted_size: int = MAX_EXTRACTED_SIZE,
    max_file_count: int = MAX_FILE_COUNT,
    max_individual_file_size: int = MAX_INDIVIDUAL_FILE_SIZE,
) -> ArchiveInfo:
    """Validate and safely extract a ZIP archive into an isolated temp dir.

    Raises ArchiveError on any validation failure.
    """
    validate_zip_signature(data)

    if len(data) > max_zip_size:
        raise ArchiveError(
            f"Archive too large: {len(data) / 1024 / 1024:.1f} MB "
            f"(max {max_zip_size / 1024 / 1024:.0f} MB)"
        )

    try:
        zip_ref = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ArchiveError("Corrupted or invalid ZIP archive") from exc

    temp_dir = tempfile.mkdtemp(prefix="shadow_review_")

    # Use one native root for extraction, review and cleanup.
    if os.name == "nt" and not temp_dir.startswith("\\\\?\\"):
        if temp_dir.startswith("\\\\"):
            temp_dir = "\\\\?\\UNC\\" + temp_dir[2:]
        else:
            temp_dir = "\\\\?\\" + os.path.abspath(temp_dir)

    try:
        extracted = 0
        count = 0
        entries: list[dict] = []

        for info in zip_ref.infolist():
            # Reject encrypted entries
            if info.flag_bits & 0x1:
                raise ArchiveError("Encrypted ZIP entries are not supported")

            # Reject nested archives
            name = info.filename
            if name.lower().endswith((".zip", ".jar", ".war", ".ear")):
                raise ArchiveError("Nested archives are not allowed")

            # Reject absolute paths
            if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
                raise ArchiveError(f"Absolute path rejected: {name}")

            # Reject path traversal
            norm = os.path.normpath(name)
            if norm.startswith("..") or os.path.isabs(norm):
                raise ArchiveError(f"Path traversal rejected: {name}")

            if "\\" in info.orig_filename or "\x00" in info.orig_filename:
                raise ArchiveError("ZIP paths must use forward slashes and contain no NUL")
            if len(name.encode("utf-8")) > 3500:
                raise ArchiveError("ZIP path exceeds 3500 UTF-8 bytes")
            for part in name.removesuffix("/").split("/"):
                if len(part.encode("utf-8")) > 255:
                    raise ArchiveError("Filename component exceeds 255 UTF-8 bytes")
                if part == "..":
                    raise ArchiveError("Path traversal rejected")
                if (not part or part.endswith((" ", ".")) or re.search(r'[<>:"|?*\x00-\x1f]', part)
                        or re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3]",
                                        part.split(".")[0].rstrip(), re.I)):
                    raise ArchiveError(f"Unsupported portable filename: {part!r}")

            # Reject directory entries from counting
            if name.endswith("/") or name.endswith("\\"):
                continue

            count += 1
            if count > max_file_count:
                raise ArchiveError(
                    f"Too many files: {count} (max {max_file_count})"
                )

            # Decompression bomb: compare compressed vs uncompressed
            if info.file_size > max_individual_file_size:
                raise ArchiveError(
                    f"File too large: {name} ({info.file_size / 1024 / 1024:.1f} MB)"
                )

            # Reject symlink-like external attributes (Unix symlink bit)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ArchiveError(f"Symbolic link rejected: {name}")

            extracted += info.file_size
            if extracted > max_extracted_size:
                raise ArchiveError(
                    f"Extraction bomb: total size exceeds {max_extracted_size / 1024 / 1024:.0f} MB"
                )

            entries.append(
                {
                    # ZIP entries always use forward slashes; keep them as-is
                    # (os.path.normpath on Windows would convert to backslashes).
                    "name": name.replace("\\", "/"),
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "dir": False,
                }
            )

        try:
            zip_ref.extractall(temp_dir)
        except OSError as exc:
            if exc.errno in (22, 36) or getattr(exc, "winerror", None) in (123, 206):
                raise ArchiveError("Filename or path exceeds local filesystem limits") from exc
            raise

        return ArchiveInfo(
            name=filename,
            size=len(data),
            file_count=count,
            extracted_size=extracted,
            temp_dir=temp_dir,
            entries=entries,
        )
    except ArchiveError:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise ArchiveError(f"Archive processing failed: {exc}") from exc


def cleanup_temp_dir(temp_dir: Optional[str]) -> None:
    """Remove a temporary extraction directory if it exists."""
    if temp_dir and os.path.isdir(temp_dir):
        shutil.rmtree(temp_dir, ignore_errors=True)
