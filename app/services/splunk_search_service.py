"""Best-effort retrieval of raw context from the Splunk Management API."""

from __future__ import annotations

import logging
import time
import warnings
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

import requests
from urllib3.exceptions import InsecureRequestWarning

from app.config.settings import get_settings

logger = logging.getLogger(__name__)


@lru_cache(maxsize=32)
def _warn_tls_verification_disabled(host: str) -> None:
    logger.warning(
        "Splunk TLS certificate verification is disabled for %s. "
        "Use SPLUNK_CA_BUNDLE or set SPLUNK_VERIFY_SSL=true outside a trusted lab.",
        host,
    )


class SplunkSearchService:
    FIELD_ALIASES = {
        "src_ip": ("src_ip", "src", "clientip", "c_ip", "ip", "remote_addr"),
        "dest_ip": ("dest_ip", "dest", "dst", "d_ip"),
        "user": ("user", "username"),
        "host": ("host",),
        "uri": ("uri", "uri_path", "url", "request"),
    }

    def __init__(self) -> None:
        self.settings = get_settings()

    def configured(self) -> bool:
        return bool(self.settings.splunk_host and self.settings.splunk_username and self.settings.splunk_password)

    def search_context(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        if not self.configured():
            return []
        try:
            return self._search(alert)
        except Exception as exc:  # Context enrichment must never break ingestion.
            logger.warning("Splunk context enrichment failed: %s", exc)
            return []

    def _search(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        session = requests.Session()
        verify: bool | str = self.settings.splunk_ca_bundle or self.settings.splunk_verify_ssl
        if verify is False:
            _warn_tls_verification_disabled(self.settings.splunk_host)
        timeout = min(self.settings.splunk_search_timeout, 30)
        login = self._request(
            session,
            "POST",
            f"{self.settings.splunk_host}/services/auth/login",
            data={"username": self.settings.splunk_username, "password": self.settings.splunk_password, "output_mode": "json"},
            verify=verify,
            timeout=timeout,
        )
        login.raise_for_status()
        token = login.json().get("sessionKey")
        if not token:
            raise RuntimeError("Splunk authentication returned no session key")
        headers = {"Authorization": f"Splunk {token}"}
        query, earliest, latest = self._build_query(alert)
        create = self._request(
            session,
            "POST",
            f"{self.settings.splunk_host}/services/search/jobs",
            headers=headers,
            data={"search": query, "earliest_time": earliest, "latest_time": latest, "output_mode": "json"},
            verify=verify,
            timeout=timeout,
        )
        create.raise_for_status()
        sid = create.json().get("sid")
        if not sid:
            raise RuntimeError("Splunk search returned no SID")
        deadline = time.monotonic() + self.settings.splunk_search_timeout
        while time.monotonic() < deadline:
            status = self._request(
                session,
                "GET",
                f"{self.settings.splunk_host}/services/search/jobs/{sid}",
                headers=headers,
                params={"output_mode": "json"}, verify=verify, timeout=timeout,
            )
            status.raise_for_status()
            entry = (status.json().get("entry") or [{}])[0]
            if entry.get("content", {}).get("isDone"):
                break
            time.sleep(0.5)
        else:
            raise TimeoutError("Splunk context search timed out")
        result = self._request(
            session,
            "GET",
            f"{self.settings.splunk_host}/services/search/jobs/{sid}/results",
            headers=headers,
            params={"output_mode": "json", "count": self.settings.splunk_default_limit},
            verify=verify,
            timeout=timeout,
        )
        result.raise_for_status()
        return list(result.json().get("results") or [])

    @staticmethod
    def _request(
        session: requests.Session,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        """Send one Splunk request without globally hiding TLS warnings."""
        with warnings.catch_warnings():
            if kwargs.get("verify") is False:
                warnings.simplefilter("ignore", InsecureRequestWarning)
            return session.request(method, url, **kwargs)

    def _build_query(self, alert: dict[str, Any]) -> tuple[str, int, int]:
        raw = alert.get("raw_alert") if isinstance(alert.get("raw_alert"), dict) else {}
        timestamp = raw.get("_time") or raw.get("timestamp") or alert.get("created_at")
        epoch = self._epoch(timestamp)
        clauses: list[str] = []
        for canonical, aliases in self.FIELD_ALIASES.items():
            value = next((raw.get(alias) for alias in aliases if raw.get(alias)), None)
            if value is None:
                continue
            escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')[:512]
            fields = " OR ".join(f'{name}="{escaped}"' for name in aliases)
            if canonical == "src_ip":
                fields += f' OR "{escaped}"'
            clauses.append(f"({fields})")
        filters = " AND ".join(clauses[:4]) or "*"
        limit = self.settings.splunk_default_limit
        return f"search index=* {filters} | sort -_time | head {limit}", epoch - 600, epoch + 300

    @staticmethod
    def _epoch(value: Any) -> int:
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.replace(".", "", 1).isdigit()):
            return int(float(value))
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        else:
            dt = datetime.now(timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
