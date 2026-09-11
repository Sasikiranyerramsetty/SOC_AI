from app.services.prompt_builder_service import PromptBuilderService


def test_operational_failure_fields_are_excluded_from_security_evidence():
    prompt = PromptBuilderService().build(
        alert={
            "detection_id": "WEB-AUTH-001",
            "raw": {"attempts": 21, "status": 400},
            "error_message": "MODEL_ERROR_SHOULD_NOT_APPEAR",
            "analysis_status": "Failed",
            "ai_verdict": "Needs Analyst Review",
            "verdict": "Needs Analyst Review",
        },
        stored_logs=[],
        splunk_logs=[],
        knowledge={},
    )

    assert "MODEL_ERROR_SHOULD_NOT_APPEAR" not in prompt
    assert '"attempts": 21' in prompt
    assert '"status": 400' in prompt
