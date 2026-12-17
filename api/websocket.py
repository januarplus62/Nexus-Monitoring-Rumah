"""WebSocket hub: pushes engine events to connected dashboards in real time."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from core.event_manager import Event
from security.authentication import Principal
from security.authorization import authorize_websocket

log = logging.getLogger("nexus.websocket")

MAX_CLIENTS = 50
SEND_TIMEOUT = 5.0
REVALIDATE_SECONDS = 60
RESTRICTED_PREFIXES = {"security.": "audit.view", "serversec.": "audit.view"}  # topic prefix -> permission needed to receive it


class WebSocketHub:
    def __init__(self, max_clients: int = MAX_CLIENTS) -> None:
        self.max_clients = max_clients
        self._clients: dict[WebSocket, Principal] = {}
        self._lock = asyncio.Lock()

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def add(self, ws: WebSocket, principal: Principal) -> bool:
        async with self._lock:
            if len(self._clients) >= self.max_clients:
                return False
            self._clients[ws] = principal
            return True

    async def remove(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.pop(ws, None)

    @staticmethod
    def allowed(principal: Principal, topic: str | None, payload: Any = None) -> bool:
        for prefix, perm in RESTRICTED_PREFIXES.items():
            if topic and topic.startswith(prefix):
                return principal.can(perm)
        # notifications about logins carry usernames/IPs: same rule as the security.* events
        if topic and topic.startswith("notification.") and isinstance(payload, dict) \
                and str(payload.get("category") or "").startswith("security."):
            return principal.can("audit.view")
        return True

    async def broadcast(self, message: dict[str, Any]) -> int:
        async with self._lock:
            clients = [ws for ws, p in self._clients.items() if self.allowed(p, message.get("topic"), message.get("payload"))]
        if not clients:
            return 0

        async def send(ws: WebSocket) -> WebSocket | None:
            try:
                await asyncio.wait_for(ws.send_json(message), timeout=SEND_TIMEOUT)
                return None
            except Exception:  # closed, slow or broken client
                return ws

        failed = [ws for ws in await asyncio.gather(*(send(c) for c in clients)) if ws is not None]
        for ws in failed:
            await self.remove(ws)
            try:
                await ws.close()
            except Exception:
                pass
        return len(clients) - len(failed)

    async def on_event(self, event: Event) -> None:
        await self.broadcast({"type": "event", **event.as_dict()})


def build_router(hub: WebSocketHub) -> APIRouter:
    router = APIRouter()

    @router.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        principal = await authorize_websocket(ws)
        if principal is None:
            await ws.close(code=1008)  # policy violation: not authenticated / wrong origin
            return
        await ws.accept()
        if not await hub.add(ws, principal):
            await ws.close(code=1013, reason="too many connections")
            return
        engine = ws.app.state.engine
        try:
            recent = [e for e in engine.events.recent(20) if hub.allowed(principal, e["topic"], e["payload"])]
            await ws.send_json({"type": "hello", "user": principal.public(), "health": engine.latest_health,
                                "recent": recent})
            while True:
                try:
                    msg = await asyncio.wait_for(ws.receive_json(), REVALIDATE_SECONDS)
                except asyncio.TimeoutError:
                    ws.state.principal = "unset"  # re-check: session may have been revoked or expired
                    if await authorize_websocket(ws) is None:
                        await ws.close(code=1008, reason="session ended")
                        return
                    continue
                if isinstance(msg, dict) and msg.get("type") == "ping":
                    await ws.send_json({"type": "pong"})
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            log.debug("websocket closed: %s", exc)
        finally:
            await hub.remove(ws)

    return router
