"""Environment-backed application settings."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache

from dotenv import load_dotenv

load_dotenv()


def _bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = os.getenv("APP_NAME", "Autonomous SOC AI")
    app_version: str = os.getenv("APP_VERSION", "1.0.0")
    app_env: str = os.getenv("APP_ENV", "development")
    debug: bool = _bool("DEBUG")
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    host: str = os.getenv("HOST", "127.0.0.1")
    port: int = _int("PORT", 8000)
    frontend_url: str = os.getenv("FRONTEND_URL", "http://127.0.0.1:4200")

    mongodb_uri: str = os.getenv("MONGODB_URI", "")
    database_name: str = os.getenv("DATABASE_NAME", "SOC_AI")
    knowledge_base_collection: str = os.getenv("KNOWLEDGE_BASE_COLLECTION", "knowledgebase")

    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
    gemini_fallback_models: str = os.getenv(
        "GEMINI_FALLBACK_MODELS", "gemini-flash-lite-latest"
    )
    temperature: float = _float("TEMPERATURE", 0.0)
    max_output_tokens: int = _int("MAX_OUTPUT_TOKENS", 8192)
    request_timeout: int = _int("REQUEST_TIMEOUT", 90)
    max_retries: int = _int("MAX_RETRIES", 2)
    prompt_version: str = os.getenv("PROMPT_VERSION", "1.0")

    splunk_host: str = os.getenv("SPLUNK_HOST", "").rstrip("/")
    splunk_username: str = os.getenv("SPLUNK_USERNAME", "")
    splunk_password: str = os.getenv("SPLUNK_PASSWORD", "")
    splunk_verify_ssl: bool = _bool("SPLUNK_VERIFY_SSL", True)
    splunk_ca_bundle: str = os.getenv("SPLUNK_CA_BUNDLE", "").strip()
    splunk_search_timeout: int = _int("SPLUNK_SEARCH_TIMEOUT", 60)
    splunk_default_limit: int = _int("SPLUNK_DEFAULT_LIMIT", 200)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
