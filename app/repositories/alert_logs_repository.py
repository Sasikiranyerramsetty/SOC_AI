from __future__ import annotations

from typing import Any

from pymongo import ASCENDING

from app.config.database import database_manager


class AlertLogsRepository:
    @property
    def collection(self):
        collection = database_manager.collection("alert_logs")
        collection.create_index([("alert_id", ASCENDING), ("created_at", ASCENDING)])
        collection.create_index("event_id", unique=True)
        return collection

    def create_many(self, documents: list[dict[str, Any]]) -> int:
        if not documents:
            return 0
        return len(self.collection.insert_many(documents).inserted_ids)

    def list_for_alert(self, alert_id: str, limit: int = 500) -> list[dict[str, Any]]:
        return list(self.collection.find({"alert_id": alert_id}).sort("created_at", ASCENDING).limit(limit))
