from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from app.repositories import KnowledgeBaseRepository
from app.utils.serialization import json_safe

router = APIRouter(prefix="/api/v1/knowledge-base", tags=["knowledge-base"])


@router.get("/{rule_id}/mitigations")
def mitigations(rule_id: str) -> dict[str, Any]:
    item = KnowledgeBaseRepository().get_by_rule_id(rule_id)
    if not item:
        raise HTTPException(status_code=404, detail="Knowledge base rule not found")
    return {
        "success": True,
        "rule_id": rule_id,
        "recommended_mitigations": json_safe(item.get("recommended_mitigations") or {}),
        "response_actions": json_safe(item.get("response_actions") or []),
    }
