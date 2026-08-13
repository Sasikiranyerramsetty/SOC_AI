"""Construct an evidence-rich, structured SOC investigation prompt."""

from __future__ import annotations

import json
from typing import Any

from app.config.settings import get_settings
from app.utils.serialization import json_safe


class PromptBuilderService:
    KB_FIELDS = (
        "rule_metadata", "ai_context", "llm_context", "mitre_attack",
        "attack_description", "attack_objective", "attacker_behavior",
        "indicators_of_compromise", "true_positive_indicators",
        "false_positive_indicators", "confidence_rules", "investigation_steps",
        "business_impact", "recommended_mitigations", "response_actions",
        "incident_response_playbook",
    )

    def build(
        self,
        alert: dict[str, Any],
        stored_logs: list[dict[str, Any]],
        splunk_logs: list[dict[str, Any]],
        knowledge: dict[str, Any],
    ) -> str:
        selected_knowledge = {key: knowledge[key] for key in self.KB_FIELDS if key in knowledge}
        context = {
            "alert": json_safe(alert),
            "stored_webhook_events": json_safe(stored_logs[:200]),
            "splunk_context_events": json_safe(splunk_logs[:200]),
            "rule_knowledge": json_safe(selected_knowledge),
        }
        return f"""You are a senior SOC analyst. Investigate the supplied security alert using only the evidence provided. Do not invent events, authorization, impact, or successful exploitation. Distinguish an attack attempt from confirmed compromise. If evidence is incomplete, say exactly what is missing.

Prompt version: {get_settings().prompt_version}

INVESTIGATION CONTEXT
{json.dumps(context, indent=2, ensure_ascii=False, default=str)}

Return one JSON object with all these fields:
{{
  "summary": "concise evidence-based explanation",
  "confidence_score": 0,
  "confidence_level": "Low|Medium|High",
  "verdict": "True Positive|False Positive|Needs More Data|Needs Analyst Review",
  "mitre_attack": [],
  "attack_chain": [],
  "evidence": [],
  "business_impact": "",
  "recommended_actions": [],
  "next_steps": []
}}
"""
