"""Async WebSocket manager with MessagePack binary option and backpressure packet-preview dropping."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

import msgpack
from fastapi import WebSocket


@dataclass
class _ClientConn:
    ws: WebSocket
    use_msgpack: bool = False
    dropped_previews: int = 0


class WebSocketManager:
    """Broadcasts JSON or MessagePack micro-batches with guaranteed alert delivery under backpressure."""

    def __init__(self) -> None:
        self._clients: dict[WebSocket, _ClientConn] = {}
        self._lock = asyncio.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue_depth_soft_limit = 64
        self._inflight = 0

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, use_msgpack: bool = False) -> None:
        await websocket.accept()
        async with self._lock:
            self._clients[websocket] = _ClientConn(ws=websocket, use_msgpack=use_msgpack)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._clients.pop(websocket, None)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._clients.values())
        if not targets:
            return

        # Backpressure: drop non-critical packet previews if slow clients back up; ALWAYS deliver alerts
        is_preview = event_type == "packet_batch"
        if is_preview and self._inflight > self._queue_depth_soft_limit:
            return

        envelope = {"type": event_type, "data": payload}
        text_msg: str | None = None
        bin_msg: bytes | None = None

        self._inflight += 1
        stale: list[WebSocket] = []
        try:
            for client in targets:
                try:
                    if client.use_msgpack:
                        if bin_msg is None:
                            bin_msg = msgpack.packb(envelope, use_bin_type=True, default=str)
                        await asyncio.wait_for(client.ws.send_bytes(bin_msg), timeout=2.0)
                    else:
                        if text_msg is None:
                            text_msg = json.dumps(envelope, default=str)
                        await asyncio.wait_for(client.ws.send_text(text_msg), timeout=2.0)
                except Exception:
                    stale.append(client.ws)
        finally:
            self._inflight = max(0, self._inflight - 1)

        if stale:
            async with self._lock:
                for ws in stale:
                    self._clients.pop(ws, None)

    def broadcast_threadsafe(self, event_type: str, payload: dict[str, Any]) -> None:
        loop = self._loop
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(event_type, payload), loop)

    @property
    def client_count(self) -> int:
        return len(self._clients)


ws_manager = WebSocketManager()
