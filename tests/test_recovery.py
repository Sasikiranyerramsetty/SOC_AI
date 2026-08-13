from fastapi.testclient import TestClient

from app.api.analytics import calculate_stats
from app.main import app
from app.services.soc_verdict_validator import SOCVerdictValidator
from app.services.splunk_search_service import SplunkSearchService


def test_application_imports_and_public_routes_exist():
    paths = {route.path for route in app.routes}
    expected = {
        "/health",
        "/api/v1/webhook/splunk",
        "/api/v1/alerts",
        "/api/v1/investigations/",
        "/api/v1/analytics/verdict-stats",
        "/api/v1/knowledge-base/{rule_id}/mitigations",
        "/api/v1/ws/alerts",
    }
    assert expected <= paths


def test_root_does_not_require_external_services():
    with TestClient(app) as client:
        response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_webhook_payload_requires_a_rule_id():
    with TestClient(app) as client:
        response = client.post("/api/v1/webhook/splunk", json={"result": {"src_ip": "8.8.8.8"}})
    assert response.status_code == 422


def test_validator_detects_direct_sqli_and_preserves_ai_audit():
    candidate = {
        "summary": "Suspicious request", "confidence_score": 40, "confidence_level": "Low",
        "verdict": "Needs More Data", "mitre_attack": [], "attack_chain": [], "evidence": [],
        "business_impact": "Unknown", "recommended_actions": [], "next_steps": [],
    }
    alert = {"raw_alert": {"src_ip": "8.8.8.8", "request": "/p?id=1' OR '1'='1"}}
    result = SOCVerdictValidator().validate(candidate, alert, [], [])
    assert result["verdict"] == "True Positive"
    assert result["ai_verdict"] == "Needs More Data"
    assert result["guardrail_adjusted"] is True


def test_splunk_query_has_raw_ip_fallback_and_bounded_window():
    query, earliest, latest = SplunkSearchService()._build_query(
        {"raw_alert": {"src_ip": "8.8.8.8", "_time": 1_700_000_000}}
    )
    assert 'src_ip="8.8.8.8"' in query
    assert 'OR "8.8.8.8"' in query
    assert earliest == 1_699_999_400
    assert latest == 1_700_000_300


def test_analytics_counts_verdicts():
    stats = calculate_stats([
        {"alert_id": "a", "verdict": "True Positive"},
        {"alert_id": "b", "verdict": "Needs More Data"},
    ])
    assert stats["unique_alert_count"] == 2
    assert stats["true_positive_rate"] == 50.0
