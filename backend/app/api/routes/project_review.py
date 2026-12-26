"""API routes for SHADOW's ZIP upload and project review system.

Handles secure ZIP archive upload, validation, project detection,
structure exploration, dependency inventory, configuration review,
quality review, report generation, and ownership enforcement.

All archives are treated as untrusted input. No code is executed,
no network requests are made based on archive contents,
no dependencies are installed, and no packages are downloaded.
"""

from datetime import datetime, timezone
import os
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field

from app.core.config import settings
from app.core.dependencies import get_current_user
from app.core.rate_limiter import rate_limiter
from app.crud.project_review import (
    count_review_results_by_owner,
    create_review_result_from_engine,
    delete_review_result,
    get_review_result,
    get_review_results_by_owner,
)
from app.crud.reporting import create_report, update_report
from app.models.reporting import ReportFormat, ReportStatus, ReportType
from app.services.project_review.archive import (
    ArchiveError,
    cleanup_temp_dir,
    validate_and_extract,
)
from app.services.project_review.engine import review_engine
from app.services.reporting.report_generator import report_generator

router = APIRouter(prefix="/project-review", tags=["project-review"])


def _build_valid_pdf_bytes(title: str, target: str, vulns: list[dict[str, Any]]) -> bytes:
    """Build a valid dependency-free PDF 1.4 document with report summary & findings."""
    def _pdf_esc(s: str) -> str:
        return str(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    lines = [
        f"SHADOW Security Assessment Report",
        f"Title: {title[:80]}",
        f"Project: {target[:80]}",
        f"Total Observations: {len(vulns)}",
        "----------------------------------------",
    ]
    for i, v in enumerate(vulns[:25], 1):
        lines.append(f"{i}. [{str(v.get('severity', 'info')).upper()}] {str(v.get('title', ''))[:70]}")

    stream_cmds = ["BT", "/F1 11 Tf", "50 760 Td", "16 TL"]
    for idx, line in enumerate(lines):
        if idx == 0:
            stream_cmds.append(f"({_pdf_esc(line)}) Tj")
        else:
            stream_cmds.append(f"T* ({_pdf_esc(line)}) Tj")
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


def _serialize_review(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    if "_id" in out:
        out["id"] = str(out.pop("_id"))
    if isinstance(out.get("created_at"), datetime):
        out["created_at"] = out["created_at"].isoformat()
    return out


class UploadPayload(BaseModel):
    zip_data: bytes = Field(..., description="ZIP archive binary data")
    filename: str = Field(..., description="Original filename of the ZIP archive")


class GenerateReportPayload(BaseModel):
    title: str = Field(..., min_length=1, max_length=200, description="Report title")
    report_format: str = Field(default="pdf", description="Output format: pdf, html, csv, json")
    include_evidence: bool = Field(default=True, description="Include evidence summaries")
    include_remediation: bool = Field(default=True, description="Include remediation guidance")


@router.post(
    "/upload",
    summary="Upload and validate a ZIP archive for project review",
)
async def upload_zip(
    file: UploadFile = File(..., description="ZIP archive binary data"),
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Upload and validate a ZIP archive for project review (multipart)."""
    _check_rate_limit(f"upload:{current_user['id']}")
    filename = file.filename or "upload.zip"
    chunks = []
    total = 0
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > 50 * 1024 * 1024:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Archive too large: {total / 1024 / 1024:.1f} MB (max 50 MB)",
                )
            chunks.append(chunk)
    finally:
        await file.close()

    data = b"".join(chunks)
    try:
        archive_info = validate_and_extract(data=data, filename=filename)
    except ArchiveError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    try:
        result = review_engine.review(archive_info)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Review processing failed: {exc}",
        )
    finally:
        cleanup_temp_dir(archive_info.temp_dir)

    inserted_id = None
    try:
        inserted_id = create_review_result_from_engine(
            result.to_dict(), current_user["id"]
        )
    except Exception:  # noqa: BLE001
        pass

    rd = result.to_dict()
    return {
        "review_id": str(inserted_id) if inserted_id else None,
        "archive_name": filename,
        "archive_bytes": len(data),
        "project_type": result.detection.project_type,
        "description": result.detection.description,
        "confidence": result.detection.confidence,
        "file_count": result.archive.file_count,
        "total_size_mb": round(result.archive.extracted_size / 1024 / 1024, 2),
        "structure_summary": rd["structure_summary"],
        "structure": rd["structure"],
        "dependencies": rd["dependencies"],
        "config_review": rd["config_review"],
        "quality": rd["quality"],
        "project_detection": rd["project_detection"],
        "config_risk_level": result.config_review.risk_level,
        "config_findings_count": len(result.config_review.findings),
    }


@router.get("/", summary="List project reviews owned by the current user")
async def list_reviews(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
) -> list[dict]:
    _check_rate_limit(current_user["id"])
    try:
        docs = get_review_results_by_owner(current_user["id"])
        return [_serialize_review(d) for d in docs[:limit]]
    except RuntimeError:
        return []


@router.get("/analytics/summary", summary="Get project review analytics summary")
async def get_review_analytics(
    current_user: dict = Depends(get_current_user),
) -> dict:
    _check_rate_limit(current_user["id"])
    try:
        docs = get_review_results_by_owner(current_user["id"])
    except RuntimeError:
        docs = []
    total_findings = sum(int(d.get("config_findings_count", 0)) for d in docs)
    return {
        "total_reviews": len(docs),
        "total_findings": total_findings,
        "by_project_type": {},
    }


@router.get("/{review_id}", summary="Get a specific project review")
async def get_review(
    review_id: str,
    current_user: dict = Depends(get_current_user),
) -> dict:
    _check_rate_limit(current_user["id"])
    try:
        ObjectId(review_id)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project review not found")
    try:
        doc = get_review_result(review_id)
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")
    if not doc or doc.get("owner_id") != current_user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project review not found")
    return _serialize_review(doc)


@router.delete("/{review_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a project review")
async def remove_review(
    review_id: str,
    current_user: dict = Depends(get_current_user),
) -> None:
    _check_rate_limit(current_user["id"])
    try:
        ObjectId(review_id)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project review not found")
    doc = get_review_result(review_id)
    if not doc or doc.get("owner_id") != current_user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project review not found")
    delete_review_result(review_id)


@router.post("/{review_id}/config-review", summary="Get configuration review findings for a review")
async def get_review_config(
    review_id: str,
    current_user: dict = Depends(get_current_user),
) -> dict:
    doc = await get_review(review_id, current_user)
    return doc.get("config_review", {})


@router.post("/{review_id}/report", summary="Generate a downloadable report from a project review")
async def generate_review_report(
    review_id: str,
    payload: GenerateReportPayload,
    current_user: dict = Depends(get_current_user),
) -> dict:
    _check_rate_limit(current_user["id"])
    doc = await get_review(review_id, current_user)

    fmt_str = payload.report_format.lower().strip()
    try:
        report_format = ReportFormat(fmt_str)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported report format. Use pdf, html, csv, or json.",
        ) from exc

    findings_raw = (doc.get("config_review") or {}).get("findings") or []
    vulns: list[dict[str, Any]] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    target_name = doc.get("archive_name") or doc.get("project_type") or "project-archive"

    for idx, f in enumerate(findings_raw, 1):
        sev = str(f.get("severity", "info")).lower()
        if sev not in severity_counts:
            sev = "info"
        severity_counts[sev] += 1
        vulns.append({
            "id": f"pr-{review_id}-{idx}",
            "title": f.get("title") or "Configuration observation",
            "description": f.get("description") or "",
            "severity": sev,
            "confidence": "high",
            "cvss_score": None,
            "cwe_id": f.get("cwe") or "CWE-16",
            "owasp_category": "A05:2021 - Security Misconfiguration",
            "status": "open",
            "target": target_name,
            "source_module": "project_review",
            "evidence": f.get("file") or f.get("evidence") or "",
            "remediation": f.get("remediation") or "",
            "created_at": doc.get("created_at") or datetime.now(timezone.utc).isoformat(),
        })

    now = datetime.now(timezone.utc)
    report_doc = {
        "title": payload.title,
        "report_type": ReportType.COMPREHENSIVE.value,
        "report_format": report_format.value,
        "target": target_name,
        "review_id": review_id,
        "description": f"Project review report for {target_name}",
        "owner_id": current_user["id"],
        "status": ReportStatus.GENERATING.value,
        "file_path": None,
        "file_size": None,
        "created_at": now,
        "updated_at": now,
        "completed_at": None,
        "error_message": None,
        "vulnerability_count": len(vulns),
        "findings_by_severity": severity_counts,
    }
    report_id = str(create_report(report_doc))

    if report_format == ReportFormat.JSON:
        content = report_generator._generate_json_report(
            report_id, payload.title, ReportType.COMPREHENSIVE, current_user["id"],
            target_name, vulns, payload.include_evidence, payload.include_remediation,
        )
    elif report_format == ReportFormat.CSV:
        content = report_generator._generate_csv_report(
            report_id, payload.title, ReportType.COMPREHENSIVE, current_user["id"],
            target_name, vulns, payload.include_evidence,
        )
    elif report_format == ReportFormat.HTML:
        content = report_generator._generate_html_report(
            report_id, payload.title, ReportType.COMPREHENSIVE, current_user["id"],
            target_name, vulns, payload.include_evidence, payload.include_remediation,
        )
    else:
        content = _build_valid_pdf_bytes(payload.title, target_name, vulns)

    os.makedirs(settings.report_storage_path, exist_ok=True)
    file_path = os.path.join(settings.report_storage_path, f"report_{report_id}.{report_format.value}")
    with open(file_path, "wb") as fp:
        fp.write(content)

    update_report(report_id, {
        "status": ReportStatus.COMPLETED.value,
        "file_path": file_path,
        "file_size": len(content),
        "completed_at": datetime.now(timezone.utc),
        "vulnerability_count": len(vulns),
        "findings_by_severity": severity_counts,
    })

    return {
        "report_id": report_id,
        "review_id": review_id,
        "report_format": report_format.value,
        "status": ReportStatus.COMPLETED.value,
        "file_size": len(content),
        "vulnerability_count": len(vulns),
    }
