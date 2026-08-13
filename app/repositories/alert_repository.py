from __future__ import annotations

from typing import Any

from pymongo import DESCENDING

from app.config.database import database_manager


class AlertRepository:
    @property
    def collection(self):
        collection = database_manager.collection("alerts")
        collection.create_index("alert_id", unique=True)
        collection.create_index("dedupe_key")
        collection.create_index([("created_at", DESCENDING)])
        return collection

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        self.collection.insert_one(document)
        return document

    def get(self, alert_id: str) -> dict[str, Any] | None:
        return self.collection.find_one({"alert_id": alert_id})

    def get_by_dedupe_key(self, dedupe_key: str) -> dict[str, Any] | None:
        return self.collection.find_one({"dedupe_key": dedupe_key})

    def list(self, *, limit: int, skip: int, source: str | None = None) -> tuple[list[dict[str, Any]], int]:
        query: dict[str, Any] = {}
        if source:
            query["source"] = {"$regex": f"^{source}$", "$options": "i"}
        total = self.collection.count_documents(query)
        items = list(self.collection.find(query).sort("created_at", DESCENDING).skip(skip).limit(limit))
        return items, total

    def update(self, alert_id: str, values: dict[str, Any]) -> dict[str, Any] | None:
        self.collection.update_one({"alert_id": alert_id}, {"$set": values})
        return self.get(alert_id)
