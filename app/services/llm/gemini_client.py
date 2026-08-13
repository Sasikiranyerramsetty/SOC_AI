"""Small, isolated Gemini JSON client."""

from __future__ import annotations

import json
from typing import Any

from google import genai
from google.genai import types

from app.config.settings import get_settings


class GeminiClient:
    def __init__(self) -> None:
        self.settings = get_settings()

    def generate_json(self, prompt: str) -> dict[str, Any]:
        if not self.settings.gemini_api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured")
        client = genai.Client(api_key=self.settings.gemini_api_key)
        response = client.models.generate_content(
            model=self.settings.gemini_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=self.settings.temperature,
                max_output_tokens=self.settings.max_output_tokens,
                response_mime_type="application/json",
            ),
        )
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
