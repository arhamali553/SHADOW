"""Reconnaissance and asset inventory API routes."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.rate_limiter import rate_limiter
from app.core.dependencies import get_current_user, require_role
from app.services.recon.recon_service import recon_service
from app.models.reconnaissance import AssetType

router = APIRouter(prefix="/recon", tags=["reconnaissance"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


@router.post(
    "/scan",
    summary="Run reconnaissance scan",
    description="Run a passive reconnaissance scan against an authorized target. "
    "Only targets in ASSESSMENT_ALLOWED_HOSTS may be scanned.",
)
async def run_recon(
    target: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    try:
        result = recon_service.run_reconnaissance(
            target=target,
            owner_id=current_user["id"],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Reconnaissance failed: {str(exc)}",
        )
    return result


@router.get(
    "",
    response_model=List[dict],
    summary="List reconnaissance results",
    description="List all reconnaissance results owned by the current user.",
)
async def list_recon(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    results = recon_service.list_recon_results(current_user["id"])
    return results


@router.get(
    "/{result_id}",
    response_model=dict,
    summary="Get reconnaissance result",
    description="Get detailed reconnaissance results for a specific scan.",
)
async def get_recon(
    result_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    result = recon_service.get_recon_result(result_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Reconnaissance result not found or not owned by this user",
        )
    return result


@router.get(
    "/{result_id}/dns",
    response_model=List[dict],
    summary="Get DNS records",
    description="Get DNS records from a reconnaissance result.",
)
async def get_dns_records(
    result_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    result = recon_service.get_recon_result(result_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Reconnaissance result not found or not owned by this user",
        )
    return result.get("dns_records", [])


@router.get(
    "/{result_id}/ssl",
    response_model=Optional[dict],
    summary="Get SSL certificate",
    description="Get SSL/TLS certificate details from a reconnaissance result.",
)
async def get_ssl_cert(
    result_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> Optional[dict]:
    _check_rate_limit(current_user["id"])
    result = recon_service.get_recon_result(result_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Reconnaissance result not found or not owned by this user",
        )
    return result.get("ssl_certificate")


@router.get(
    "/{result_id}/technologies",
    response_model=List[dict],
    summary="Get web technologies",
    description="Get detected web technologies from a reconnaissance result.",
)
async def get_technologies(
    result_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    result = recon_service.get_recon_result(result_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Reconnaissance result not found or not owned by this user",
        )
    return result.get("web_technologies", [])


# ---------------------------------------------------------------------------
# Asset inventory routes
# ---------------------------------------------------------------------------


@router.get(
    "/assets",
    response_model=List[dict],
    summary="List assets",
    description="List all assets in the inventory owned by the current user.",
)
async def list_assets(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    assets = recon_service.list_assets(current_user["id"])
    return assets


@router.get(
    "/assets/graph",
    response_model=dict,
    summary="Get asset relationship graph",
    description="Get a graph representation of assets and their relationships "
    "for visualization.",
)
async def get_asset_graph(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    graph = recon_service.get_asset_graph(current_user["id"])
    return graph


@router.get(
    "/assets/{asset_type}",
    response_model=List[dict],
    summary="List assets by type",
    description="List assets of a specific type (domain, ip_address, certificate, service).",
)
async def list_assets_by_type(
    asset_type: AssetType,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    assets = recon_service.list_assets_by_type(current_user["id"], asset_type)
    return assets
