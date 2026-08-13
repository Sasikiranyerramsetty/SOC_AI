"""Deterministic evidence guardrail applied after the LLM response."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any


class SOCVerdictValidator:
    ATTACK_PATTERNS = re.compile(
        r"(?:union(?:/\*.*?\*/|\s)+select|(?:'|%27)\s*(?:or|and)\s+['\"]?\d|"
        r"information_schema|xp_cmdshell|(?:sleep|pg_sleep)\s*\(|waitfor\s+delay|"
        r"\.\./|%2e%2e|/etc/passwd|<script|cmd\.exe|powershell|/wp-admin|/\.env)",
        re.IGNORECASE,
    )
    BENIGN_PATTERNS = re.compile(
        r"(?:authorized|approved)[-_ ]?(?:scanner|scan|pentest|test)|allowlisted|whitelisted|trusted_source",
        re.IGNORECASE,
    )

    def validate(
        self,
        candidate: dict[str, Any],
        alert: dict[str, Any],
        stored_logs: list[dict[str, Any]],
        splunk_logs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        evidence_objects: list[Any] = [alert.get("raw_alert", {}), *stored_logs, *splunk_logs]
        evidence_text = json.dumps(evidence_objects, default=str, ensure_ascii=False)
        raw_event_count = len(stored_logs) + len(splunk_logs)
        has_evidence = bool(raw_event_count or alert.get("raw_alert"))
        direct_attack = bool(self.ATTACK_PATTERNS.search(evidence_text))
        strong_benign = bool(self.BENIGN_PATTERNS.search(evidence_text))
        source_ip = self._source_ip(alert, evidence_objects)
        external = self._is_external(source_ip)

        if not has_evidence:
            verdict, score, reason = "Needs More Data", 25, "No raw alert or log evidence was available."
        elif strong_benign:
            verdict, score, reason = "False Positive", 90, "Evidence contains an explicit authorized or allowlisted source marker."
        elif direct_attack:
            verdict, score, reason = "True Positive", 95 if external else 88, "Raw evidence contains a direct attack payload or sensitive-path probe."
        else:
            verdict, score, reason = "Needs Analyst Review", 55, "Evidence is present but does not support a deterministic TP/FP decision."

        ai_verdict = str(candidate.get("verdict") or "Needs More Data")
        ai_score = self._score(candidate.get("confidence_score"))
        level = self._level(score)
        result = dict(candidate)
        result.update({
            "ai_verdict": ai_verdict,
            "ai_confidence_score": ai_score,
            "ai_confidence_level": candidate.get("confidence_level") or self._level(ai_score),
            "policy_verdict": verdict,
            "policy_confidence_score": score,
            "policy_confidence_level": level,
            "verdict": verdict,
            "confidence_score": score,
            "confidence_level": level,
            "guardrail_adjusted": ai_verdict.strip().lower() != verdict.lower(),
            "guardrail_reason": reason,
            "soc_validation": {
                "policy_verdict": verdict,
                "policy_confidence_score": score,
                "policy_confidence_level": level,
                "reasons": [reason],
                "features": {
                    "source_ip": source_ip,
                    "source_is_external": external,
                    "raw_event_count": raw_event_count,
                    "has_direct_attack_payload": direct_attack,
                    "has_sensitive_endpoint": bool(re.search(r"/(?:admin|wp-admin|\.env|etc/passwd)", evidence_text, re.I)),
                    "has_strong_benign_evidence": strong_benign,
                },
            },
        })
        return result

    @staticmethod
    def _source_ip(alert: dict[str, Any], objects: list[Any]) -> str:
        raw = alert.get("raw_alert") or {}
        for key in ("src_ip", "src", "clientip", "remote_addr", "ip"):
            if isinstance(raw, dict) and raw.get(key):
                return str(raw[key])
        text = json.dumps(objects, default=str)
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        return match.group(0) if match else ""

    @staticmethod
    def _is_external(value: str) -> bool | None:
        if not value:
            return None
        try:
            ip = ipaddress.ip_address(value)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
        except ValueError:
            return None

    @staticmethod
    def _score(value: Any) -> int:
        try:
            return max(0, min(100, int(float(value))))
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _level(score: int) -> str:
        return "High" if score >= 80 else "Medium" if score >= 50 else "Low"
