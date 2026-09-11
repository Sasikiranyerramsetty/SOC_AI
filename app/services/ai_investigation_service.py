"""Orchestrate evidence collection, LLM analysis, policy validation and persistence."""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from uuid import uuid4

from app.repositories import (
    AlertLogsRepository,
    AlertRepository,
    InvestigationRepository,
    KnowledgeBaseRepository,
)
from app.services.llm.gemini_client import GeminiClient
from app.services.prompt_builder_service import PromptBuilderService
from app.services.realtime_service import realtime_hub
from app.services.soc_verdict_validator import SOCVerdictValidator
from app.services.splunk_search_service import SplunkSearchService
from app.utils.serialization import json_safe, utc_now

logger = logging.getLogger(__name__)


class InvestigationError(RuntimeError):
    pass


class AIInvestigationService:
    REQUIRED_FIELDS = {
        "summary", "confidence_score", "confidence_level", "verdict", "mitre_attack",
        "attack_chain", "evidence", "business_impact", "recommended_actions", "next_steps",
    }

    def __init__(self) -> None:
        self.alerts = AlertRepository()
        self.logs = AlertLogsRepository()
        self.investigations = InvestigationRepository()
        self.knowledge = KnowledgeBaseRepository()
        self.splunk = SplunkSearchService()
        self.prompts = PromptBuilderService()
        self.llm = GeminiClient()
        self.validator = SOCVerdictValidator()

    async def investigate(self, alert_id: str) -> dict[str, Any]:
        alert = self.alerts.get(alert_id)
        if not alert:
            raise InvestigationError(f"Alert {alert_id} was not found")
        if str(alert.get("analysis_status", "")).strip().lower() == "in progress":
            raise InvestigationError(f"Investigation for alert {alert_id} is already in progress")
        knowledge = self.knowledge.get_by_rule_id(str(alert.get("rule_id", "")))
        if not knowledge:
            raise InvestigationError(f"Knowledge base rule {alert.get('rule_id')} was not found")

        updated_alert = self.alerts.update(alert_id, {
            "analysis_status": "In Progress",
            "error_message": None,
            "updated_at": utc_now(),
        })
        if updated_alert:
            alert = updated_alert
        try:
            stored_logs = self.logs.list_for_alert(alert_id)
            splunk_logs = await asyncio.to_thread(self.splunk.search_context, alert)
            prompt = self.prompts.build(alert, stored_logs, splunk_logs, knowledge)
            candidate = await asyncio.to_thread(self.llm.generate_json, prompt)
            missing = sorted(self.REQUIRED_FIELDS - candidate.keys())
            if missing:
                raise InvestigationError(f"Gemini response is missing required fields: {', '.join(missing)}")
            result = self.validator.validate(candidate, alert, stored_logs, splunk_logs)
            now = utc_now()
            document: dict[str, Any] = {
                "investigation_id": str(uuid4()),
                "alert_id": alert_id,
                "rule_id": alert["rule_id"],
                "llm_model": self.llm.last_model or self.llm.settings.gemini_model,
                **result,
                "raw_llm_response": candidate,
                "status": "Completed",
                "created_at": now,
                "completed_at": now,
            }
            self.investigations.create(document)
            alert_update = {
                key: document[key]
                for key in (
                    "verdict", "confidence_score", "confidence_level", "ai_verdict",
                    "ai_confidence_score", "policy_verdict", "policy_confidence_score",
                    "activity_disposition", "attack_outcome", "guardrail_adjusted",
                    "guardrail_reason", "soc_validation",
                )
                if key in document
            }
            alert_update.update({
                "analysis_status": "Completed",
                "error_message": None,
                "investigation_id": document["investigation_id"],
                "updated_at": now,
            })
            updated_alert = self.alerts.update(alert_id, alert_update)
            safe_document = json_safe(document)
            await realtime_hub.broadcast({
                "type": "investigation.completed",
                "alert_id": alert_id,
                "alert": json_safe(updated_alert),
                "investigation": safe_document,
            })
            return safe_document
        except Exception as exc:
            logger.exception("Investigation failed for alert %s", alert_id)
            self.alerts.update(alert_id, {
                "analysis_status": "Failed",
                "error_message": str(exc)[:1000],
                "updated_at": utc_now(),
            })
            await realtime_hub.broadcast({"type": "investigation.failed", "alert_id": alert_id})
            raise

    async def investigate_background(self, alert_id: str) -> None:
        try:
            await self.investigate(alert_id)
        except Exception:
            # The failure is persisted and logged; background errors must not affect webhook delivery.
            return
