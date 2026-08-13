from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, status

from app.repositories import AlertLogsRepository, AlertRepository
from app.schemas.splunk_alert import AlertCreateRequest, AlertLogsRequest
from app.services.splunk_webhook_service import SplunkWebhookService, UnknownRuleError
from app.utils.serialization import json_safe, utc_now

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_alert(payload: AlertCreateRequest) -> dict[str, Any]:
    try:
        alert, duplicate = await SplunkWebhookService().process_alert(payload)
    except UnknownRuleError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"success": True, "duplicate": duplicate, "alert": alert}


@router.get("")
def list_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    skip: int = Query(default=0, ge=0),
    source: str | None = Query(default=None, max_length=64),
) -> dict[str, Any]:
    items, total = AlertRepository().list(limit=limit, skip=skip, source=source)
    return {"success": True, "total": total, "limit": limit, "skip": skip, "alerts": json_safe(items)}


@router.get("/{alert_id}")
def get_alert(alert_id: str) -> dict[str, Any]:
    item = AlertRepository().get(alert_id)
    if not item:
        raise HTTPException(status_code=404, detail="Alert not found")
    return json_safe(item)


@router.post("/{alert_id}/logs", status_code=status.HTTP_201_CREATED)
def save_alert_logs(alert_id: str, payload: AlertLogsRequest) -> dict[str, Any]:
    alerts = AlertRepository()
    if not alerts.get(alert_id):
        raise HTTPException(status_code=404, detail="Alert not found")
    now = utc_now()
    documents = [
        {**event, "alert_id": alert_id, "event_id": str(uuid4()), "raw_log": event, "created_at": now}
        for event in payload.logs
    ]
    count = AlertLogsRepository().create_many(documents)
    return {"success": True, "saved": count}


@router.get("/{alert_id}/logs")
def get_alert_logs(alert_id: str, limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
    if not AlertRepository().get(alert_id):
        raise HTTPException(status_code=404, detail="Alert not found")
    logs = AlertLogsRepository().list_for_alert(alert_id, limit)
    return {"success": True, "total": len(logs), "logs": json_safe(logs)}
