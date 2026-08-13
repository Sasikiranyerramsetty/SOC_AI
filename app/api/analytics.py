from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from app.repositories import InvestigationRepository

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])


def _normalized(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", " ").replace("-", " ")


def _logical_key(item: dict[str, Any]) -> tuple[str, ...]:
    raw = item.get("raw_alert") if isinstance(item.get("raw_alert"), dict) else {}
    return (
        str(item.get("rule_id") or ""),
        str(raw.get("src_ip") or raw.get("src") or ""),
        str(raw.get("dest_ip") or raw.get("dest") or ""),
        str(raw.get("attack_type") or raw.get("attack_name") or ""),
        str(item.get("dedupe_key") or item.get("alert_id") or ""),
    )


def calculate_stats(items: list[dict[str, Any]]) -> dict[str, Any]:
    # Repository ordering is newest first, so the first logical outcome wins.
    unique: dict[tuple[str, ...], dict[str, Any]] = {}
    for item in items:
        unique.setdefault(_logical_key(item), item)
    counts = {"true_positive": 0, "false_positive": 0, "needs_more_data": 0, "needs_review": 0, "unknown": 0}
    for item in unique.values():
        verdict = _normalized(item.get("verdict"))
        if verdict == "true positive": counts["true_positive"] += 1
        elif verdict == "false positive": counts["false_positive"] += 1
        elif verdict == "needs more data": counts["needs_more_data"] += 1
        elif verdict in {"needs analyst review", "needs review"}: counts["needs_review"] += 1
        else: counts["unknown"] += 1
    total = len(unique)
    classified = counts["true_positive"] + counts["false_positive"]
    rate = lambda number, denominator: round(number * 100 / denominator, 2) if denominator else 0.0
    return {
        "success": True,
        "total_investigations": total,
        "raw_investigation_count": len(items),
        "unique_alert_count": total,
        "classified_count": classified,
        "true_positive_count": counts["true_positive"],
        "false_positive_count": counts["false_positive"],
        "needs_more_data_count": counts["needs_more_data"],
        "needs_review_count": counts["needs_review"],
        "unknown_count": counts["unknown"],
        "true_positive_rate": rate(counts["true_positive"], total),
        "classified_true_positive_rate": rate(counts["true_positive"], classified),
        "false_positive_rate": rate(counts["false_positive"], total),
        "needs_more_data_rate": rate(counts["needs_more_data"], total),
        "needs_review_rate": rate(counts["needs_review"], total),
    }


@router.get("/verdict-stats")
def verdict_stats() -> dict[str, Any]:
    return calculate_stats(InvestigationRepository().all())


@router.get("/true-positive-rate")
def true_positive_rate() -> dict[str, Any]:
    stats = verdict_stats()
    return {"success": True, "true_positive_rate": stats["true_positive_rate"], "total": stats["unique_alert_count"]}
