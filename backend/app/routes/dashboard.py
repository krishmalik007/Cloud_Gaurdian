from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query

from app.auth.permissions import require_role
from app.logger import logger
from app.services.dashboard_service import dashboard_service

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"]
)


@router.get("/summary")
async def dashboard_summary(
    provider: Optional[str] = Query(None, description="Optional cloud provider filter (AWS, GCP, AZURE)"),
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """
    Retrieve dashboard summary.
    Accessible by ADMIN and ANALYST.
    """
    try:
        return dashboard_service.get_summary(provider=provider)

    except Exception as e:
        logger.exception("Dashboard summary failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/provider-stats")
async def provider_stats(
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """
    Retrieve cloud provider statistics.
    Accessible by ADMIN and ANALYST.
    """
    try:
        return dashboard_service.get_provider_stats()

    except Exception as e:
        logger.exception("Provider statistics failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/risk-distribution")
async def risk_distribution(
    provider: Optional[str] = Query(None, description="Optional cloud provider filter"),
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """
    Retrieve incident risk distribution.
    Accessible by ADMIN and ANALYST.
    """
    try:
        return dashboard_service.get_risk_distribution(provider=provider)

    except Exception as e:
        logger.exception("Risk distribution failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/recent-incidents")
async def recent_incidents(
    limit: int = Query(10, ge=1, le=100),
    provider: Optional[str] = Query(None, description="Optional cloud provider filter"),
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """
    Retrieve recent incidents.
    Accessible by ADMIN and ANALYST.
    """
    try:
        return dashboard_service.get_recent_incidents(limit, provider=provider)

    except Exception as e:
        logger.exception("Recent incidents failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/service-stats")
async def service_stats(
    provider: Optional[str] = Query(None, description="Optional cloud provider filter"),
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """Retrieve most active cloud services."""
    try:
        return dashboard_service.get_service_stats(provider=provider)
    except Exception as e:
        logger.exception("Service stats failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/threat-categories")
async def threat_categories(
    provider: Optional[str] = Query(None, description="Optional cloud provider filter"),
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """Retrieve breakdown of detected threat categories / alert types."""
    try:
        return dashboard_service.get_threat_categories(provider=provider)
    except Exception as e:
        logger.exception("Threat categories failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/collectors")
async def collector_health(
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """Retrieve authorized collector status and last ingestion metrics for AWS and GCP."""
    try:
        return dashboard_service.get_collector_health()
    except Exception as e:
        logger.exception("Collector health lookup failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )


@router.get("/active-analysts")
async def active_analysts(
    current_user=Depends(require_role("ADMIN", "ANALYST"))
):
    """
    Retrieve active analyst accounts count.
    """
    try:
        return dashboard_service.get_active_analysts_count()
    except Exception as e:
        logger.exception("Active analysts count failed.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred."
        )