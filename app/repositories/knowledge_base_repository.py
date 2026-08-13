from __future__ import annotations

from typing import Any

from app.config.database import database_manager
from app.config.settings import get_settings


class KnowledgeBaseRepository:
    @property
    def collection(self):
        return database_manager.collection(get_settings().knowledge_base_collection)

    def get_by_rule_id(self, rule_id: str) -> dict[str, Any] | None:
        return self.collection.find_one(
            {"$or": [{"rule_id": rule_id}, {"rule_metadata.rule_id": rule_id}]}
        )
