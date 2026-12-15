"""In-process async publish/subscribe bus.

Topics are dotted strings ("system.health", "device.new"). A subscriber can
listen to an exact topic, a prefix wildcard ("device.*") or everything ("*").
A failing handler is logged and never affects other handlers or the publisher.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("nexus.events")

Handler = Callable[["Event"], Awaitable[None] | None]


@dataclass(frozen=True)
class Event:
    topic: str
    payload: dict[str, Any]
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return {"topic": self.topic, "payload": self.payload, "ts": self.ts}


class EventManager:
    def __init__(self, history_size: int = 200) -> None:
        self._subs: dict[str, list[Handler]] = defaultdict(list)
        self._history: deque[Event] = deque(maxlen=history_size)
        self.handler_errors = 0

    def subscribe(self, topic: str, handler: Handler) -> Callable[[], None]:
        if not topic:
            raise ValueError("topic must be non-empty")
        self._subs[topic].append(handler)

        def unsubscribe() -> None:
            try:
                self._subs[topic].remove(handler)
            except ValueError:
                pass
        return unsubscribe

    def _matching(self, topic: str) -> list[Handler]:
        out: list[Handler] = []
        for pattern, handlers in self._subs.items():
            if pattern == "*" or pattern == topic or (
                pattern.endswith(".*") and topic.startswith(pattern[:-1])
            ):
                out.extend(handlers)
        return out

    async def publish(self, topic: str, payload: dict[str, Any] | None = None) -> Event:
        event = Event(topic, dict(payload or {}))
        self._history.append(event)
        for handler in self._matching(topic):
            try:
                result = handler(event)
                if inspect.isawaitable(result):
                    await result
            except asyncio.CancelledError:
                raise
            except Exception:
                self.handler_errors += 1
                log.exception("event handler failed", extra={"ctx": {"topic": topic}})
        return event

    def recent(self, limit: int = 50, prefix: str | None = None) -> list[dict[str, Any]]:
        items = [e for e in self._history if prefix is None or e.topic.startswith(prefix)]
        return [e.as_dict() for e in items[-limit:]]
