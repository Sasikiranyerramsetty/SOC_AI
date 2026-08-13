"""Thread-safe MongoDB connection manager."""

from __future__ import annotations

import threading
from typing import Any

from pymongo import MongoClient
from pymongo.database import Database

from app.config.settings import get_settings


class DatabaseManager:
    _instance: "DatabaseManager | None" = None
    _lock = threading.Lock()

    def __new__(cls) -> "DatabaseManager":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._client = None
        return cls._instance

    _client: MongoClient[Any] | None

    @property
    def client(self) -> MongoClient[Any]:
        if self._client is None:
            settings = get_settings()
            if not settings.mongodb_uri:
                raise RuntimeError("MONGODB_URI is not configured")
            with self._lock:
                if self._client is None:
                    self._client = MongoClient(
                        settings.mongodb_uri,
                        serverSelectionTimeoutMS=5000,
                        tz_aware=True,
                    )
        return self._client

    @property
    def database(self) -> Database[Any]:
        return self.client[get_settings().database_name]

    def collection(self, name: str):
        return self.database[name]

    def ping(self) -> bool:
        self.client.admin.command("ping")
        return True

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None


database_manager = DatabaseManager()
