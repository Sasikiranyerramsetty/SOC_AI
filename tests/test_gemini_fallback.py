from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from google.genai import errors

from app.services.llm.gemini_client import GeminiClient


def _client() -> GeminiClient:
    client = GeminiClient.__new__(GeminiClient)
    client.settings = SimpleNamespace(
        gemini_model="primary-model",
        gemini_fallback_models="fallback-model",
        temperature=0.1,
        max_output_tokens=256,
    )
    client.last_model = None
    return client


def test_retryable_capacity_error_uses_fallback_model() -> None:
    client = _client()
    response = SimpleNamespace(text='{"status":"ok"}')
    api = Mock()
    api.models.generate_content.side_effect = [
        errors.ServerError(
            503,
            {"error": {"code": 503, "status": "UNAVAILABLE", "message": "busy"}},
        ),
        response,
    ]

    assert client._generate_with_fallback(api, "prompt") == {"status": "ok"}
    assert client.last_model == "fallback-model"
    assert [call.kwargs["model"] for call in api.models.generate_content.call_args_list] == [
        "primary-model",
        "fallback-model",
    ]


def test_non_retryable_error_does_not_use_fallback_model() -> None:
    client = _client()
    api = Mock()
    api.models.generate_content.side_effect = errors.ClientError(
        400,
        {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": "bad prompt"}},
    )

    with pytest.raises(errors.ClientError):
        client._generate_with_fallback(api, "prompt")

    assert api.models.generate_content.call_count == 1
    assert client.last_model is None


def test_retired_model_error_uses_fallback_model() -> None:
    client = _client()
    api = Mock()
    api.models.generate_content.side_effect = [
        errors.ClientError(
            404,
            {"error": {"code": 404, "status": "NOT_FOUND", "message": "retired"}},
        ),
        SimpleNamespace(text='{"status":"ok"}'),
    ]

    assert client._generate_with_fallback(api, "prompt") == {"status": "ok"}
    assert client.last_model == "fallback-model"


def test_invalid_json_uses_fallback_model() -> None:
    client = _client()
    api = Mock()
    api.models.generate_content.side_effect = [
        SimpleNamespace(text="."),
        SimpleNamespace(text='{"status":"ok"}'),
    ]

    assert client._generate_with_fallback(api, "prompt") == {"status": "ok"}
    assert client.last_model == "fallback-model"
