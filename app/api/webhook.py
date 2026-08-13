from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from pydantic import ValidationError

from app.schemas.splunk_alert import SplunkAlertRequest
from app.services.ai_investigation_service import AIInvestigationService
from app.services.splunk_webhook_service import SplunkWebhookService, UnknownRuleError

router = APIRouter(prefix="/api/v1/webhook", tags=["webhook"])
RULE_PATTERN = re.compile(r"\b(?:WEB|NET|EDR|AUTH|CLOUD)-[A-Z0-9]+-\d{3,}\b", re.IGNORECASE)


async def parse_payload(request: Request) -> dict[str, Any]:
    content_type = request.headers.get("content-type", "").lower()
    try:
        if "application/json" in content_type:
            value = await request.json()
        else:
            form = await request.form()
            value = dict(form)
            if "payload" in value and isinstance(value["payload"], str):
                value = json.loads(value["payload"])
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Webhook body is not valid JSON or form data") from exc
    if not isinstance(value, dict):
        raise HTTPException(status_code=422, detail="Webhook body must be a JSON object")
    return value


def normalize_payload(payload: dict[str, Any]) -> SplunkAlertRequest:
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    raw = payload.get("raw_alert") if isinstance(payload.get("raw_alert"), dict) else result or payload
    candidates = [
        payload.get("rule_id"), payload.get("detection_rule_id"), payload.get("rule"),
        result.get("rule_id"), result.get("detection_rule_id"), result.get("rule"),
    ]
    label = str(payload.get("search_name") or payload.get("savedsearch_name") or "")
    match = RULE_PATTERN.search(label)
    rule_id = next((str(value) for value in candidates if value), match.group(0) if match else "")
    if not rule_id:
        raise HTTPException(
            status_code=422,
            detail="No detection rule ID found. Supply rule_id or include it in search_name.",
        )
    try:
        return SplunkAlertRequest(
            rule_id=rule_id.upper(),
            severity=str(payload.get("severity") or result.get("severity") or "medium"),
            splunk_sid=payload.get("splunk_sid") or payload.get("sid"),
            source=str(payload.get("source") or "Splunk"),
            raw_alert=raw,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc


async def handle_splunk_webhook(request: Request, background_tasks: BackgroundTasks) -> dict[str, Any]:
    normalized = normalize_payload(await parse_payload(request))
    try:
        alert, duplicate = await SplunkWebhookService().process_alert(normalized)
    except UnknownRuleError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not duplicate:
        background_tasks.add_task(AIInvestigationService().investigate_background, alert["alert_id"])
    return {
        "success": True,
        "duplicate": duplicate,
        "alert_id": alert["alert_id"],
        "analysis_status": alert.get("analysis_status"),
    }


@router.post("/splunk")
async def splunk_webhook(request: Request, background_tasks: BackgroundTasks) -> dict[str, Any]:
    return await handle_splunk_webhook(request, background_tasks)


@router.get("/health")
def webhook_health() -> dict[str, Any]:
    return {"status": "ready", "webhook": "/api/v1/webhook/splunk"}
