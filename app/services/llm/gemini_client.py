"""Small, isolated Gemini JSON client."""

from __future__ import annotations

import json
import logging
from typing import Any

from google import genai
from google.genai import errors, types

from app.config.settings import get_settings

logger = logging.getLogger(__name__)


RETRYABLE_STATUS_CODES = [408, 429, 500, 502, 503, 504]
MODEL_FALLBACK_STATUS_CODES = {*RETRYABLE_STATUS_CODES, 404}


class GeminiClient:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.last_model: str | None = None

    def generate_json(self, prompt: str) -> dict[str, Any]:
        if not self.settings.gemini_api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured")
        client = genai.Client(
            api_key=self.settings.gemini_api_key,
            http_options=types.HttpOptions(
                timeout=self.settings.request_timeout * 1000,
                retry_options=types.HttpRetryOptions(
                    # Fail over to the next configured model instead of holding
                    # a request on one overloaded model for several minutes.
                    attempts=1,
                    initial_delay=1.0,
                    max_delay=8.0,
                    exp_base=2.0,
                    jitter=0.5,
                    http_status_codes=RETRYABLE_STATUS_CODES,
                ),
            ),
        )
        return self._generate_with_fallback(client, prompt)

    def _parse_response(self, response: Any) -> dict[str, Any]:
        text = (response.text or "").strip()
        if text.startswith("```"):
            text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("Gemini did not return valid JSON") from exc
        if not isinstance(value, dict):
            raise ValueError("Gemini response must be a JSON object")
        return value

    def _generate_with_fallback(self, client: genai.Client, prompt: str) -> dict[str, Any]:
        models = self._model_candidates()
        for index, model in enumerate(models):
            try:
                response = client.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        temperature=self.settings.temperature,
                        max_output_tokens=self.settings.max_output_tokens,
                        response_mime_type="application/json",
                    ),
                )
                value = self._parse_response(response)
                self.last_model = model
                if index:
                    logger.info("Gemini fallback model %s completed the request", model)
                return value
            except errors.APIError as exc:
                has_fallback = index + 1 < len(models)
                if exc.code not in MODEL_FALLBACK_STATUS_CODES or not has_fallback:
                    raise
                logger.warning(
                    "Gemini model %s returned unavailable HTTP %s; trying fallback model %s",
                    model,
                    exc.code,
                    models[index + 1],
                )
            except ValueError as exc:
                has_fallback = index + 1 < len(models)
                if not has_fallback:
                    raise
                logger.warning(
                    "Gemini model %s returned an invalid structured response (%s); "
                    "trying fallback model %s",
                    model,
                    exc,
                    models[index + 1],
                )
        raise RuntimeError("No Gemini models are configured")

    def _model_candidates(self) -> list[str]:
        configured = [
            self.settings.gemini_model,
            *(item.strip() for item in self.settings.gemini_fallback_models.split(",")),
        ]
        return list(dict.fromkeys(model for model in configured if model))
