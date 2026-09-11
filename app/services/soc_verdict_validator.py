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
    AUTHORIZATION_PATTERNS = re.compile(
        r"(?:authorized|approved)[-_ ]+(?:(?:security|penetration)[-_ ]+)?"
        r"(?:scanner|scan|pentest|test|exercise)|allowlisted|whitelisted|trusted_source",
        re.IGNORECASE,
    )
    SIMULATION_PATTERNS = re.compile(
        r"splunk[-_ /]?test|test[-_ /]?spray|security[-_ ]?simulation|attack[-_ ]?simulation|"
        r"purple[-_ ]?team|red[-_ ]?team",
        re.IGNORECASE,
    )
    CREDENTIAL_ATTACK_PATTERNS = re.compile(
        r"password\s*spray|brute\s*force|credential\s*attack",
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
        behavioral_attack = self._has_structured_attack_behavior(alert)
        attack_observed = direct_attack or behavioral_attack
        authorized_activity = bool(self.AUTHORIZATION_PATTERNS.search(evidence_text))
        simulation_marker = bool(self.SIMULATION_PATTERNS.search(evidence_text))
        source_ip = self._source_ip(alert, evidence_objects)
        external = self._is_external(source_ip)
        status_codes = self._status_codes(alert)
        ai_verdict = self._verdict(candidate.get("verdict"))
        ai_score = self._score(candidate.get("confidence_score"))
        decision_source = "deterministic_policy"

        if not has_evidence:
            verdict, score, reason = "Needs More Data", 25, "No raw alert or log evidence was available."
        elif attack_observed:
            verdict = "True Positive"
            score = 95 if direct_attack and external else 90 if behavioral_attack else 88
            if authorized_activity:
                reason = (
                    "The attack behavior occurred. An authorization marker changes the activity disposition, "
                    "not the detection verdict."
                )
            elif simulation_marker:
                reason = (
                    "The attack behavior occurred. A simulation marker was observed, but test tooling does not "
                    "make an accurate detection a False Positive."
                )
            else:
                reason = "Raw evidence contains attack behavior or a direct attack payload."
        elif authorized_activity:
            verdict, score, reason = "False Positive", 90, (
                "No attack behavior was established and the evidence contains an explicit authorized or "
                "allowlisted activity marker."
            )
        elif ai_verdict == "True Positive" and ai_score >= 70:
            verdict, score = ai_verdict, ai_score
            reason = (
                "The AI True Positive verdict was retained because evidence was available, confidence was "
                "sufficient, and deterministic SOC policy found no contradiction."
            )
            decision_source = "ai_validated"
        elif ai_verdict == "False Positive" and ai_score >= 70:
            verdict, score, reason = (
                "Needs Analyst Review",
                65,
                "The AI proposed False Positive, but no authoritative benign or allowlist evidence supports closure.",
            )
        elif ai_verdict == "Needs More Data":
            verdict, score = "Needs More Data", max(25, min(ai_score or 35, 49))
            reason = "The available evidence is incomplete, matching the AI request for more data."
            decision_source = "ai_validated"
        elif ai_verdict == "Needs Analyst Review":
            verdict, score = "Needs Analyst Review", max(50, min(ai_score or 55, 69))
            reason = "The AI identified unresolved ambiguity that requires analyst context."
            decision_source = "ai_validated"
        else:
            verdict, score, reason = (
                "Needs Analyst Review",
                55,
                "The AI confidence was too low for an autonomous TP/FP decision.",
            )

        level = self._level(score)
        activity_disposition = self._activity_disposition(
            verdict, attack_observed, authorized_activity, simulation_marker
        )
        attack_outcome = self._attack_outcome(attack_observed, status_codes)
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
            "activity_disposition": activity_disposition,
            "attack_outcome": attack_outcome,
            "guardrail_adjusted": ai_verdict.strip().lower() != verdict.lower(),
            "guardrail_reason": reason,
            "soc_validation": {
                "policy_verdict": verdict,
                "policy_confidence_score": score,
                "policy_confidence_level": level,
                "decision_source": decision_source,
                "reasons": [reason],
                "features": {
                    "source_ip": source_ip,
                    "source_is_external": external,
                    "raw_event_count": raw_event_count,
                    "has_direct_attack_payload": direct_attack,
                    "has_structured_attack_behavior": behavioral_attack,
                    "has_sensitive_endpoint": bool(re.search(r"/(?:admin|wp-admin|\.env|etc/passwd)", evidence_text, re.I)),
                    "has_authorization_evidence": authorized_activity,
                    "has_simulation_marker": simulation_marker,
                    "status_codes": status_codes,
                },
            },
        })
        if verdict == "True Positive" and ai_verdict != "True Positive":
            result.update(self._corrected_true_positive_content(
                alert, source_ip, simulation_marker, authorized_activity, attack_outcome
            ))
        return result

    def _has_structured_attack_behavior(self, alert: dict[str, Any]) -> bool:
        raw = alert.get("raw_alert") or {}
        if not isinstance(raw, dict):
            return False
        attack_type = str(raw.get("attack_type") or raw.get("mitre_subtechnique") or "")
        technique_id = str(raw.get("mitre_subtechnique_id") or raw.get("mitre_technique_id") or "")
        detection_text = " ".join(str(raw.get(key) or "") for key in (
            "detection_name", "detection_category", "detection_reason"
        ))
        attempts = self._number(raw.get("attempt_count") or raw.get("attempts") or raw.get("count"))
        known_attack_tool = self._truthy(raw.get("known_spray_tool") or raw.get("known_attack_tool"))
        explicit_credential_attack = bool(self.CREDENTIAL_ATTACK_PATTERNS.search(attack_type))
        mapped_credential_attack = technique_id.upper() in {"T1110", "T1110.003"}
        detected_credential_pattern = bool(self.CREDENTIAL_ATTACK_PATTERNS.search(detection_text)) and attempts >= 5
        return explicit_credential_attack or mapped_credential_attack or detected_credential_pattern or known_attack_tool

    @staticmethod
    def _activity_disposition(
        verdict: str,
        attack_observed: bool,
        authorized_activity: bool,
        simulation_marker: bool,
    ) -> str:
        if attack_observed and authorized_activity:
            return "Authorized Security Test"
        if attack_observed and simulation_marker:
            return "Suspected Security Simulation"
        if attack_observed or verdict == "True Positive":
            return "Suspicious Activity"
        if verdict == "False Positive":
            return "Benign / Expected Activity"
        return "Undetermined"

    @staticmethod
    def _attack_outcome(attack_observed: bool, status_codes: list[int]) -> str:
        if not attack_observed:
            return "Not established"
        if status_codes and all(400 <= code < 500 for code in status_codes):
            return "Attempted — no successful compromise observed"
        return "Attempted — outcome not confirmed"

    @staticmethod
    def _corrected_true_positive_content(
        alert: dict[str, Any],
        source_ip: str,
        simulation_marker: bool,
        authorized_activity: bool,
        attack_outcome: str,
    ) -> dict[str, Any]:
        raw = alert.get("raw_alert") or {}
        attack_type = str(raw.get("attack_type") or raw.get("detection_name") or "attack activity")
        attempts = raw.get("attempt_count") or raw.get("attempts") or raw.get("count")
        endpoint = raw.get("target_endpoints") or raw.get("uri") or raw.get("uri_path") or "the target"
        actor = source_ip or "the observed source"
        count_text = f"{attempts} " if attempts not in (None, "") else ""
        simulation_text = (
            " An explicit authorization marker identifies it as an approved security test."
            if authorized_activity
            else " A test-tool marker suggests a security simulation, but authorization should be verified."
            if simulation_marker
            else ""
        )
        return {
            "summary": (
                f"This is a True Positive detection: {actor} generated {count_text}{attack_type} "
                f"activity against {endpoint}. {attack_outcome}.{simulation_text} Authorization affects the "
                "response disposition, not whether the detected attack behavior occurred."
            ),
            "business_impact": (
                "Attack behavior reached the monitored service. The supplied evidence does not establish a "
                "successful compromise."
            ),
            "recommended_actions": [
                "Record the detection as a True Positive attack attempt.",
                "Verify the simulation owner, approved scope, source IP, and exercise time window.",
                "Review authentication and application logs for successful responses, sessions, or account impact.",
                "Use explicit exercise metadata for suppression; do not trust or allowlist a User-Agent alone.",
            ],
            "next_steps": [
                "Confirm whether the activity was an authorized security exercise.",
                "If authorized and contained, close the response disposition as an authorized simulation while retaining the True Positive detection.",
                "If unauthorized, follow the credential-attack containment and investigation playbook.",
            ],
        }

    @staticmethod
    def _status_codes(alert: dict[str, Any]) -> list[int]:
        raw = alert.get("raw_alert") or {}
        if not isinstance(raw, dict):
            return []
        values = [raw.get(key) for key in ("status_codes", "status", "status_code", "http_status")]
        codes: set[int] = set()
        for value in values:
            for match in re.findall(r"\b[1-5]\d{2}\b", str(value or "")):
                codes.add(int(match))
        return sorted(codes)

    @staticmethod
    def _truthy(value: Any) -> bool:
        return str(value or "").strip().lower() in {"1", "true", "yes", "y"}

    @staticmethod
    def _number(value: Any) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0

    @staticmethod
    def _verdict(value: Any) -> str:
        normalized = str(value or "").strip().lower().replace("_", " ").replace("-", " ")
        return {
            "true positive": "True Positive",
            "false positive": "False Positive",
            "needs more data": "Needs More Data",
            "needs analyst review": "Needs Analyst Review",
        }.get(normalized, "Needs More Data")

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
