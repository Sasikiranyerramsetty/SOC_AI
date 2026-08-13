from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.realtime_service import realtime_hub

router = APIRouter(tags=["realtime"])


@router.websocket("/api/v1/ws/alerts")
async def alert_events(websocket: WebSocket) -> None:
    await realtime_hub.connect(websocket)
    await websocket.send_json({"type": "connection.ready"})
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await realtime_hub.disconnect(websocket)
