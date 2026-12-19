"""WebSocket connection registry and safe JSON broadcast manager."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import WebSocket

from backend.api.config import get_max_ws_connections


class ConnectionManager:
    """Manages active WebSocket subscribers and safely broadcasts JSON payloads."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self._pending_connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def accept(self, websocket: WebSocket) -> bool:
        """Accept a WebSocket if within capacity, deferring broadcast registration."""
        max_conn = get_max_ws_connections()
        async with self._lock:
            if len(self.active_connections) + len(self._pending_connections) >= max_conn:
                await websocket.close(code=1013, reason="Server WebSocket capacity reached.")
                return False
            await websocket.accept()
            self._pending_connections.add(websocket)
        return True

    async def register(self, websocket: WebSocket) -> None:
        """Add an accepted WebSocket to active broadcast subscribers."""
        async with self._lock:
            self._pending_connections.discard(websocket)
            if websocket not in self.active_connections:
                self.active_connections.append(websocket)

    async def connect(self, websocket: WebSocket) -> bool:
        """Accept and immediately register a new WebSocket connection if within capacity."""
        if not await self.accept(websocket):
            return False
        await self.register(websocket)
        return True

    async def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection if pending or registered."""
        async with self._lock:
            self._pending_connections.discard(websocket)
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

    async def send_personal(self, websocket: WebSocket, payload: dict[str, Any]) -> None:
        """Send a JSON payload to a single WebSocket client."""
        try:
            await websocket.send_json(payload)
        except Exception:
            await self.disconnect(websocket)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        """Broadcast a JSON payload to all active clients, pruning disconnected ones."""
        async with self._lock:
            snapshot = list(self.active_connections)

        if not snapshot:
            return

        stale: list[WebSocket] = []
        for connection in snapshot:
            try:
                await connection.send_json(payload)
            except Exception:
                stale.append(connection)

        if stale:
            async with self._lock:
                for conn in stale:
                    if conn in self.active_connections:
                        self.active_connections.remove(conn)
