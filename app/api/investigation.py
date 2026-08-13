from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, status

from app.repositories import InvestigationRepository
from app.services.ai_investigation_service import AIInvestigationService, InvestigationError
from app.utils.serialization import json_safe

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@router.post("/{alert_id}", status_code=status.HTTP_201_CREATED)
async def investigate_alert(alert_id: str) -> dict[str, Any]:
    try:
        return await AIInvestigationService().investigate(alert_id)
    except InvestigationError as exc:
        code = 404 if "not found" in str(exc).lower() else 422
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/")
def list_investigations(
    limit: int = Query(default=50, ge=1, le=500),
    skip: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items, total = InvestigationRepository().list(limit=limit, skip=skip)
    return {
        "success": True, "total": total, "limit": limit, "skip": skip,
        "investigations": json_safe(items),
    }


@router.get("/id/{investigation_id}")
def get_by_investigation_id(investigation_id: str) -> dict[str, Any]:
    item = InvestigationRepository().get_by_id(investigation_id)
    if not item:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return json_safe(item)


@router.get("/{alert_id}")
def get_for_alert(alert_id: str) -> dict[str, Any]:
    item = InvestigationRepository().get_latest_for_alert(alert_id)
    if not item:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return json_safe(item)
