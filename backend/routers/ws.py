"""WebSocket endpoint streaming live packets, metrics ticks, and alerts."""

from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from backend.ws_manager import ws_manager

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/live")
async def websocket_live(websocket: WebSocket, format: str = Query(default="json")):
    use_msgpack = format.lower().strip() == "msgpack"
    await ws_manager.connect(websocket, use_msgpack=use_msgpack)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_text('{"type":"pong","data":{}}')
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)
