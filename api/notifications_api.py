"""Notification Center and Auto Recovery API.

Read access: `view` (security notifications additionally need `audit.view`).
Mark read/unread: `notifications.manage`. Rules, channels, secrets, test messages and manual
recovery actions: `system.manage`. Secrets are write-only: responses only say whether one is set.
"""
from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from notifications.channels import (SECRET_NAMES, ChannelError, TelegramChannel, valid_telegram_token,
                                    validate_webhook_url, webhook_hint)
from notifications.notification_manager import NotificationError
from security.audit import audit_request
from security.authentication import Principal
from security.authorization import require

router = APIRouter(prefix="/api", tags=["notifications"])


def _nm(request: Request):
    return request.app.state.notifications


def _can_security(principal: Principal) -> bool:
    return principal.can("audit.view")


async def _call(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except NotificationError as exc:
        raise HTTPException(400, str(exc))


# ------------------------------------------------------------------ notifications

@router.get("/notifications")
async def list_notifications(request: Request, principal: Principal = Depends(require("view")),
                             unread: bool | None = None,
                             severity: Literal["info", "warning", "critical"] | None = None,
                             category: str | None = Query(None, max_length=40),
                             before_id: int | None = Query(None, ge=1),
                             limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    return await _call(_nm(request).list, can_security=_can_security(principal), unread=unread, severity=severity,
                       category=category, before_id=before_id, limit=limit)


@router.get("/notifications/summary")
async def notifications_summary(request: Request, principal: Principal = Depends(require("view"))) -> dict[str, Any]:
    return await _call(_nm(request).summary, can_security=_can_security(principal))


class ReadIn(BaseModel):
    ids: list[int] | None = Field(None, max_length=500, description="omit to apply to all visible notifications")
    read: bool = True


@router.post("/notifications/read")
async def mark_read(request: Request, body: ReadIn,
                    principal: Principal = Depends(require("notifications.manage"))) -> dict[str, Any]:
    changed = await _call(_nm(request).set_read, body.ids, body.read, user_id=principal.user_id,
                          can_security=_can_security(principal))
    if changed:
        await request.app.state.engine.events.publish("notification.read", {"ids": body.ids, "read": body.read})
    return {"changed": changed}


# ------------------------------------------------------------------ settings & channels (admin)

@router.get("/notifications/settings", dependencies=[Depends(require("system.manage"))])
async def get_settings(request: Request) -> dict[str, Any]:
    nm = _nm(request)
    s = await _call(nm.public_settings)
    s["delivery"] = await _call(nm.delivery_summary)
    return s


@router.put("/notifications/settings", dependencies=[Depends(require("system.manage"))])
async def put_settings(request: Request, body: dict[str, Any]) -> dict[str, Any]:
    result = await _call(_nm(request).update_settings, body)
    await audit_request(request, "notifications.settings", detail={"keys": sorted(body)})
    return result


class SecretIn(BaseModel):
    value: str = Field(..., min_length=1, max_length=2048)


@router.put("/notifications/channels/telegram/token", dependencies=[Depends(require("system.manage"))])
async def set_telegram_token(request: Request, body: SecretIn) -> dict[str, Any]:
    token = body.value.strip()
    if not valid_telegram_token(token):
        raise HTTPException(400, "Telegram bot token has an invalid format (expected <digits>:<key> from @BotFather)")
    nm = _nm(request)
    try:   # proves the token works before it is stored (getMe)
        bot = await TelegramChannel(token, "0", transport=nm.transport).verify()
    except ChannelError as exc:
        await audit_request(request, "notifications.telegram_token", detail={"verified": False}, success=False)
        raise HTTPException(424, f"Telegram rejected the token: {exc}")
    await asyncio.to_thread(request.app.state.secrets.set, SECRET_NAMES["telegram"], token)
    await audit_request(request, "notifications.telegram_token", detail={"verified": True, "bot": bot})
    return {"stored": True, "bot_username": bot}


class WebhookIn(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048)
    signing_secret: str | None = Field(None, min_length=16, max_length=256)


@router.get("/notifications/channels/telegram/chats", dependencies=[Depends(require("system.manage"))])
async def telegram_chats(request: Request) -> dict[str, Any]:
    """Find the chat id: chats that sent a message to the bot in the last 24 hours (uses the stored token)."""
    token = await asyncio.to_thread(request.app.state.secrets.get, SECRET_NAMES["telegram"])
    if not token:
        raise HTTPException(409, "save the bot token first")
    bot = getattr(request.app.state, "telegram_bot", None)
    if bot is not None and bot.active:
        # the command bot is long-polling: a second getUpdates consumer would conflict (HTTP 409)
        return {"chats": bot.recent_chats()}
    try:
        chats = await TelegramChannel(token, "0", transport=_nm(request).transport).recent_chats()
    except ChannelError as exc:
        raise HTTPException(424, f"Telegram: {exc}")
    return {"chats": chats}


class BotIn(BaseModel):
    model_config = {"extra": "forbid"}
    enabled: bool | None = None
    photos: bool | None = None
    extra_chat_ids: list[str] | None = Field(None, max_length=10)
    daily_summary: str | None = Field(None, max_length=5)


@router.get("/notifications/bot", dependencies=[Depends(require("system.manage"))])
async def bot_status(request: Request) -> dict[str, Any]:
    """Telegram Command Center: settings and live state of the read-only command bot."""
    return await asyncio.to_thread(request.app.state.telegram_bot.status)


@router.put("/notifications/bot", dependencies=[Depends(require("system.manage"))])
async def bot_update(request: Request, body: BotIn) -> dict[str, Any]:
    from notifications.telegram_bot import BotError
    raw = body.model_dump(exclude_none=True)
    try:
        await asyncio.to_thread(request.app.state.telegram_bot.update_settings, raw)
    except BotError as exc:
        raise HTTPException(400, str(exc))
    await audit_request(request, "notifications.bot", detail=raw)
    return await asyncio.to_thread(request.app.state.telegram_bot.status)


@router.put("/notifications/channels/webhook", dependencies=[Depends(require("system.manage"))])
async def set_webhook(request: Request, body: WebhookIn) -> dict[str, Any]:
    try:
        url = validate_webhook_url(body.url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    secrets = request.app.state.secrets
    await asyncio.to_thread(secrets.set, SECRET_NAMES["webhook"], url)
    if body.signing_secret:
        await asyncio.to_thread(secrets.set, SECRET_NAMES["webhook_signing"], body.signing_secret)
    hint = webhook_hint(url)
    await asyncio.to_thread(_nm(request).settings_repo.set, "notifications.webhook_hint", hint)
    await audit_request(request, "notifications.webhook", detail={"host": hint, "signed": bool(body.signing_secret)})
    return {"stored": True, "url_hint": hint, "signed": bool(body.signing_secret)}


@router.put("/notifications/channels/email/password", dependencies=[Depends(require("system.manage"))])
async def set_email_password(request: Request, body: SecretIn) -> dict[str, Any]:
    """SMTP password (stored encrypted in the SecretStore, never returned)."""
    if any(c in body.value for c in "\r\n\x00"):
        raise HTTPException(400, "password must not contain line breaks")
    await asyncio.to_thread(request.app.state.secrets.set, SECRET_NAMES["email"], body.value)
    await audit_request(request, "notifications.email_password")
    return {"stored": True}


@router.delete("/notifications/channels/{channel}", dependencies=[Depends(require("system.manage"))])
async def delete_channel_secret(request: Request, channel: Literal["telegram", "webhook", "email"]) -> dict[str, Any]:
    secrets = request.app.state.secrets
    names = {"telegram": [SECRET_NAMES["telegram"]], "email": [SECRET_NAMES["email"]],
             "webhook": [SECRET_NAMES["webhook"], SECRET_NAMES["webhook_signing"]]}[channel]
    removed = [n for n in names if await asyncio.to_thread(secrets.delete, n)]
    await _call(_nm(request).update_settings, {"channels": {channel: {"enabled": False}}})
    await audit_request(request, f"notifications.{channel}_removed")
    return {"removed": bool(removed), "enabled": False}


@router.post("/notifications/channels/{channel}/test", dependencies=[Depends(require("system.manage"))])
async def test_channel(request: Request, channel: Literal["telegram", "webhook", "email"]) -> dict[str, Any]:
    result = await _nm(request).send_test(channel)
    await audit_request(request, f"notifications.{channel}_test", detail={"ok": result["ok"]}, success=result["ok"])
    return result


@router.get("/notifications/deliveries", dependencies=[Depends(require("system.manage"))])
async def deliveries(request: Request, limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    return await _call(_nm(request).deliveries, limit)


# ------------------------------------------------------------------ auto recovery

@router.get("/recovery", dependencies=[Depends(require("view"))])
async def recovery_status(request: Request) -> dict[str, Any]:
    return request.app.state.recovery.status()


@router.get("/recovery/history", dependencies=[Depends(require("view"))])
async def recovery_history(request: Request, limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    return await asyncio.to_thread(request.app.state.recovery.history, limit)


@router.post("/recovery/modules/{name}/restart", dependencies=[Depends(require("system.manage"))])
async def restart_module(request: Request, name: str) -> dict[str, Any]:
    try:
        result = await request.app.state.recovery.restart_module(name)
    except KeyError:
        raise HTTPException(404, "unknown module")
    await audit_request(request, "recovery.restart_module", target=name, detail={"state": result["state"]},
                        success=result["state"] == "running")
    return result


@router.post("/recovery/resync", dependencies=[Depends(require("system.manage"))])
async def resync(request: Request) -> dict[str, Any]:
    from core.recovery import RESYNC_JOBS
    sched = request.app.state.engine.scheduler
    triggered = [j for j in RESYNC_JOBS if sched.trigger(j)]
    await audit_request(request, "recovery.resync", detail={"jobs": triggered})
    return {"triggered": triggered}
