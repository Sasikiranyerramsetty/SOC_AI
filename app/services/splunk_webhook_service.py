"""Splunk alert ingestion workflow."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import uuid4

from app.repositories import AlertLogsRepository, AlertRepository, KnowledgeBaseRepository
from app.schemas.splunk_alert import SplunkAlertRequest
from app.services.realtime_service import realtime_hub
from app.utils.serialization import json_safe, utc_now


class UnknownRuleError(LookupError):
    pass


class SplunkWebhookService:
    def __init__(self) -> None:
        self.alerts = AlertRepository()
        self.logs = AlertLogsRepository()
        self.knowledge = KnowledgeBaseRepository()

    async def process_alert(self, request: SplunkAlertRequest) -> tuple[dict[str, Any], bool]:
        if not self.knowledge.get_by_rule_id(request.rule_id):
            raise UnknownRuleError(f"Unknown detection rule: {request.rule_id}")
        dedupe_key = self._dedupe_key(request)
        existing = self.alerts.get_by_dedupe_key(dedupe_key)
        if existing:
            return json_safe(existing), True

        now = utc_now()
        alert_id = str(uuid4())
        document: dict[str, Any] = {
            "alert_id": alert_id,
            "rule_id": request.rule_id,
            "severity": request.severity,
            "source": request.source,
            "status": "Open",
            "analysis_status": "Queued",
            "splunk_sid": request.splunk_sid,
            "raw_alert": request.raw_alert,
            "dedupe_key": dedupe_key,
            "log_count": 0,
            "created_at": now,
            "updated_at": now,
        }
        self.alerts.create(document)
        event_documents = self._event_documents(alert_id, request.raw_alert)
        count = self.logs.create_many(event_documents)
        if count:
            document = self.alerts.update(alert_id, {"log_count": count, "updated_at": utc_now()}) or document
        await realtime_hub.broadcast({"type": "alert.created", "alert_id": alert_id, "alert": json_safe(document)})
        return json_safe(document), False

    @staticmethod
    def _dedupe_key(request: SplunkAlertRequest) -> str:
        raw = request.raw_alert
        identity = {
            "sid": request.splunk_sid,
            "rule_id": request.rule_id,
            "detection_id": raw.get("detection_id") or raw.get("rule_id"),
            "src": raw.get("src_ip") or raw.get("src") or raw.get("clientip"),
            "dest": raw.get("dest_ip") or raw.get("dest"),
            "uri": raw.get("uri") or raw.get("uri_path") or raw.get("url") or raw.get("unique_paths"),
            "time": raw.get("_time") or raw.get("timestamp") or raw.get("first_seen"),
        }
        packed = json.dumps(identity, sort_keys=True, default=str, separators=(",", ":"))
        return hashlib.sha256(packed.encode("utf-8")).hexdigest()

    @staticmethod
    def _event_documents(alert_id: str, raw: dict[str, Any]) -> list[dict[str, Any]]:
        candidates = raw.get("events") or raw.get("results")
        if not isinstance(candidates, list) or not candidates:
            candidates = [raw]
        now = utc_now()
        documents = []
        for event in candidates[:1000]:
            value = event if isinstance(event, dict) else {"_raw": str(event)}
            documents.append({
                **value,
                "alert_id": alert_id,
                "event_id": str(uuid4()),
                "raw_log": value,
                "created_at": now,
            })
        return documents
