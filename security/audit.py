"""Audit log: who changed what, when, from where. Values are redacted."""
from __future__ import annotations

import json
import time
from typing import Any

from core.logging_setup import redact
from database.database import Database


class AuditLog:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, action: str, *, target: str | None = None, detail: Any = None, user_id: int | None = None,
               username: str | None = None, client_ip: str | None = None, success: bool = True) -> int:
        if not action or len(action) > 64:
            raise ValueError("invalid audit action")
        text = detail if isinstance(detail, str) or detail is None else json.dumps(detail, default=str)
        return self.db.execute(
            "INSERT INTO audit_logs(ts, user_id, username, action, target, detail, client_ip, success)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (time.time(), user_id, username, action, target, redact(text) if text else None, client_ip, int(success)))

    def query(self, *, action: str | None = None, user_id: int | None = None, since: float | None = None,
              limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        where, params = [], []
        if action:
            where.append("action = ?")
            params.append(action)
        if user_id is not None:
            where.append("user_id = ?")
            params.append(user_id)
        if since is not None:
            where.append("ts >= ?")
            params.append(since)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        limit = max(1, min(int(limit), 1000))
        return self.db.query(f"SELECT * FROM audit_logs{clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                             params + [limit, max(0, int(offset))])


async def audit_request(request, action: str, target: str | None = None, detail: Any = None,
                        success: bool = True) -> None:
    """Record an audit entry attributed to the authenticated principal of this request."""
    import asyncio
    principal = getattr(request.state, "principal", None)
    proxy = getattr(request.state, "proxy", None)
    if proxy and proxy.get("tailscale_login"):
        # network identity is recorded next to (never instead of) the NEXUS user
        detail = {"detail": detail, "tailscale_login": proxy["tailscale_login"]} if detail is not None \
            else {"tailscale_login": proxy["tailscale_login"]}
    await asyncio.to_thread(
        request.app.state.audit.record, action, target=target, detail=detail,
        user_id=principal.user_id if principal else None, username=principal.username if principal else None,
        client_ip=request.client.host if request.client else None, success=success)
