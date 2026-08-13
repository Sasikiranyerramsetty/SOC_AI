from __future__ import annotations

from typing import Any

from pymongo import DESCENDING

from app.config.database import database_manager


class InvestigationRepository:
    @property
    def collection(self):
        collection = database_manager.collection("investigations")
        collection.create_index("investigation_id", unique=True)
        collection.create_index("alert_id")
        collection.create_index([("created_at", DESCENDING)])
        return collection

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        self.collection.insert_one(document)
        return document

    def get_by_id(self, investigation_id: str) -> dict[str, Any] | None:
        return self.collection.find_one({"investigation_id": investigation_id})

    def get_latest_for_alert(self, alert_id: str) -> dict[str, Any] | None:
        return self.collection.find_one({"alert_id": alert_id}, sort=[("created_at", DESCENDING)])

    def list(self, *, limit: int, skip: int) -> tuple[list[dict[str, Any]], int]:
        total = self.collection.count_documents({})
        items = list(self.collection.find({}).sort("created_at", DESCENDING).skip(skip).limit(limit))
        return items, total

    def all(self) -> list[dict[str, Any]]:
        return list(self.collection.find({}).sort("created_at", DESCENDING))
