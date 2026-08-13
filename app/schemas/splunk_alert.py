"""Normalized Splunk webhook contract."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SplunkAlertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    severity: str = Field(default="medium", max_length=32)
    splunk_sid: str | None = Field(default=None, max_length=512)
    source: str = Field(default="Splunk", max_length=64)
    raw_alert: dict[str, Any] = Field(default_factory=dict)


class AlertCreateRequest(SplunkAlertRequest):
    pass


class AlertLogsRequest(BaseModel):
    logs: list[dict[str, Any]] = Field(default_factory=list)
