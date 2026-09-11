from app.services.soc_verdict_validator import SOCVerdictValidator


def _candidate(verdict: str, score: int) -> dict:
    return {
        "summary": "test",
        "confidence_score": score,
        "confidence_level": "High" if score >= 80 else "Medium",
        "verdict": verdict,
    }


def test_direct_payload_overrides_ai_false_positive() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("False Positive", 95),
        {"raw_alert": {"src_ip": "8.8.8.8", "uri": "/.env"}},
        [],
        [],
    )

    assert result["verdict"] == "True Positive"
    assert result["soc_validation"]["decision_source"] == "deterministic_policy"


def test_confident_ai_verdict_is_retained_without_policy_contradiction() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("True Positive", 82),
        {"raw_alert": {"src_ip": "8.8.8.8", "attempt_count": 42}},
        [],
        [],
    )

    assert result["verdict"] == "True Positive"
    assert result["confidence_score"] == 82
    assert result["guardrail_adjusted"] is False
    assert result["soc_validation"]["decision_source"] == "ai_validated"


def test_ai_needs_more_data_is_not_promoted_to_analyst_review() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("Needs More Data", 30),
        {"raw_alert": {"uri": "/admin.php", "count": "1"}},
        [],
        [],
    )

    assert result["verdict"] == "Needs More Data"
    assert result["confidence_score"] == 30


def test_low_confidence_binary_verdict_requires_review() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("True Positive", 45),
        {"raw_alert": {"src_ip": "8.8.8.8", "attempt_count": 2}},
        [],
        [],
    )

    assert result["verdict"] == "Needs Analyst Review"


def test_simulated_password_spray_is_true_positive_not_false_positive() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("False Positive", 90),
        {
            "raw_alert": {
                "attack_type": "Password Spraying",
                "mitre_subtechnique_id": "T1110.003",
                "src_ip": "115.246.193.101",
                "attempt_count": "27",
                "status_codes": "400",
                "user_agents": "Mozilla/5.0 (compatible; Splunk-Test-Spray/1.0)",
                "target_endpoints": "/graphql/",
            }
        },
        [],
        [],
    )

    assert result["verdict"] == "True Positive"
    assert result["confidence_score"] == 90
    assert result["guardrail_adjusted"] is True
    assert result["activity_disposition"] == "Suspected Security Simulation"
    assert result["attack_outcome"] == "Attempted — no successful compromise observed"
    assert result["soc_validation"]["features"]["has_structured_attack_behavior"] is True
    assert "True Positive detection" in result["summary"]
    assert "False Positive" not in result["recommended_actions"][0]


def test_authorized_attack_simulation_remains_true_positive() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("False Positive", 95),
        {
            "raw_alert": {
                "attack_type": "Password Spraying",
                "attempt_count": 20,
                "authorization_status": "approved security test",
            }
        },
        [],
        [],
    )

    assert result["verdict"] == "True Positive"
    assert result["activity_disposition"] == "Authorized Security Test"


def test_ai_false_positive_requires_authoritative_benign_evidence() -> None:
    result = SOCVerdictValidator().validate(
        _candidate("False Positive", 94),
        {"raw_alert": {"src_ip": "8.8.8.8", "request_count": 2}},
        [],
        [],
    )

    assert result["verdict"] == "Needs Analyst Review"
    assert result["confidence_score"] == 65
