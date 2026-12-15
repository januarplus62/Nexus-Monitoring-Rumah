"""Authentication, account, user-management and security-center API."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from security.audit import audit_request
from security.authentication import AuthError, PolicyError, Principal
from security.authorization import SESSION_COOKIE, client_ip, require, require_authenticated, resolve_principal
from security.two_factor import TwoFactorError

router = APIRouter(prefix="/api")
GENERIC_FAIL = "invalid username or password"


class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class SecondFactorIn(BaseModel):
    challenge: str = Field(..., min_length=10, max_length=128)
    code: str = Field(..., min_length=6, max_length=32)


class TwoFactorSetupIn(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class TwoFactorCodeIn(BaseModel):
    code: str = Field(..., min_length=6, max_length=32)


class TwoFactorConfirmIn(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)
    code: str = Field(..., min_length=6, max_length=32)


class PasswordIn(BaseModel):
    current_password: str = Field(..., max_length=256)
    new_password: str = Field(..., max_length=256)


class TokenIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    role: Literal["admin", "operator", "viewer"] | None = None
    days: int | None = Field(None, ge=0, le=3650)


class UserIn(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., max_length=256)
    role: Literal["admin", "operator", "viewer"] = "viewer"
    must_change_password: bool = True


class UserPatch(BaseModel):
    role: Literal["admin", "operator", "viewer"] | None = None
    is_active: bool | None = None
    unlock: bool = False


class ResetIn(BaseModel):
    new_password: str = Field(..., max_length=256)


def _auth(request: Request):
    return request.app.state.auth


async def _run(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except PolicyError as exc:
        raise HTTPException(400, str(exc))
    except LookupError as exc:
        raise HTTPException(404, str(exc))


def _set_cookie(request: Request, response: Response, token: str) -> None:
    cfg = request.app.state.auth.cfg
    secure = request.url.scheme == "https" or request.app.state.settings.extra.get("security", {}).get("secure_cookies") is True
    response.set_cookie(SESSION_COOKIE, token, max_age=cfg.session_absolute_seconds, httponly=True,
                        secure=secure, samesite="strict", path="/")


# ------------------------------------------------------------------ session lifecycle

@router.get("/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    principal = await resolve_principal(request)
    users = await asyncio.to_thread(_auth(request).user_count)
    return {"setup_required": users == 0, "authenticated": principal is not None,
            "user": principal.public() if principal else None,
            "idle_logout_seconds": _auth(request).cfg.session_idle_seconds}   # the dashboard logs out on the same clock


@router.post("/auth/login")
async def login(request: Request, response: Response, body: LoginIn) -> dict[str, Any]:
    auth = _auth(request)
    ip, ua = client_ip(request), request.headers.get("user-agent")
    events = request.app.state.engine.events
    try:
        user = await asyncio.to_thread(auth.authenticate, body.username, body.password, ip, ua)
    except AuthError as exc:
        await events.publish("security.login_failed", {"username": body.username[:64], "ip": ip, "reason": exc.reason})
        await asyncio.to_thread(request.app.state.audit.record, "auth.login", target=body.username[:64],
                                detail={"reason": exc.reason}, client_ip=ip, success=False)
        if exc.reason == "locked" and exc.retry_after:
            await events.publish("security.account_locked", {"username": body.username[:64], "ip": ip})
        if exc.reason in ("rate_limited", "locked"):
            raise HTTPException(429, "too many attempts; try again later",
                                headers={"Retry-After": str(exc.retry_after or 60)})
        raise HTTPException(401, GENERIC_FAIL)
    if user.get("second_factor"):
        # password correct; no session until the authenticator code (or a recovery code) is confirmed
        challenge = await asyncio.to_thread(request.app.state.two_factor.create_challenge, user, ip, ua)
        response.headers["Cache-Control"] = "no-store"
        return {"two_factor_required": True, "challenge": challenge, "expires_in": 300}
    return await _start_session(request, response, user, ip, ua)


async def _start_session(request: Request, response: Response, user: dict[str, Any], ip: str | None, ua: str | None,
                         detail: dict[str, Any] | None = None) -> dict[str, Any]:
    auth, events = _auth(request), request.app.state.engine.events
    token, csrf, sid = await asyncio.to_thread(auth.create_session, user["id"], ip, ua)
    _set_cookie(request, response, token)
    await asyncio.to_thread(request.app.state.audit.record, "auth.login", target=user["username"], detail=detail,
                            user_id=user["id"], username=user["username"], client_ip=ip)
    if await asyncio.to_thread(auth.is_new_location, user["id"], ip):
        await events.publish("security.new_login_location", {"username": user["username"], "ip": ip})
    request.state.principal = await asyncio.to_thread(auth.resolve_session, token)
    return {"user": request.state.principal.public(), "csrf_token": csrf}


@router.post("/auth/login/2fa")
async def login_second_factor(request: Request, response: Response, body: SecondFactorIn) -> dict[str, Any]:
    auth, tf = _auth(request), request.app.state.two_factor
    ip, ua = client_ip(request), request.headers.get("user-agent")
    events = request.app.state.engine.events
    ip_key = f"ip:{ip}"
    if auth.ip_limiter.blocked(ip_key):
        raise HTTPException(429, "too many attempts; try again later",
                            headers={"Retry-After": str(auth.ip_limiter.retry_after(ip_key) or 60)})
    auth.ip_limiter.hit(ip_key)
    ch = await asyncio.to_thread(tf.take_challenge, body.challenge, ip)
    if ch is None:
        raise HTTPException(401, "login step expired or too many wrong codes; enter your password again")
    user = ch["user"]
    method = await asyncio.to_thread(tf.verify, user["id"], body.code, ip)
    try:
        await asyncio.to_thread(auth.finish_second_factor, user["id"], method is not None, ip, ua, method or "totp")
    except AuthError as exc:
        await asyncio.to_thread(request.app.state.audit.record, "auth.login", target=user["username"],
                                detail={"reason": exc.reason, "step": "2fa"}, user_id=user["id"], client_ip=ip, success=False)
        await events.publish("security.login_failed", {"username": user["username"], "ip": ip, "reason": exc.reason})
        if exc.reason == "locked":
            await asyncio.to_thread(tf.finish_challenge, ch["key"])
            await events.publish("security.account_locked", {"username": user["username"], "ip": ip})
            raise HTTPException(429, "too many attempts; try again later", headers={"Retry-After": str(exc.retry_after or 60)})
        if exc.reason != "bad_2fa":
            await asyncio.to_thread(tf.finish_challenge, ch["key"])
            raise HTTPException(401, GENERIC_FAIL)
        raise HTTPException(401, f"wrong code ({ch['tries_left']} tries left)")
    await asyncio.to_thread(tf.finish_challenge, ch["key"])
    detail = {"second_factor": method}
    if method == "recovery":
        left = (await asyncio.to_thread(tf.status, user["id"]))["recovery_codes_left"]
        detail["recovery_codes_left"] = left
        await events.publish("security.recovery_code_used", {"username": user["username"], "ip": ip, "left": left})
    out = await _start_session(request, response, user, ip, ua, detail)
    if method == "recovery":
        out["recovery_codes_left"] = detail["recovery_codes_left"]
    return out


@router.post("/auth/logout")
async def logout(request: Request, response: Response,
                 principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    if principal.session_id:
        await asyncio.to_thread(_auth(request).revoke_session, principal.session_id)
    response.delete_cookie(SESSION_COOKIE, path="/")
    await audit_request(request, "auth.logout")
    return {"logged_out": True}


@router.get("/auth/me")
async def me(request: Request, principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    out = {"user": principal.public()}
    if principal.auth == "session":
        out["csrf_token"] = _auth(request).csrf_for(request.cookies.get(SESSION_COOKIE, ""))
    return out


@router.post("/auth/password")
async def change_password(request: Request, body: PasswordIn,
                          principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    if principal.auth != "session":
        raise HTTPException(403, "password changes require an interactive session")
    try:
        await asyncio.to_thread(_auth(request).set_password, principal.user_id, body.new_password,
                                current_password=body.current_password, keep_session_id=principal.session_id)
    except PolicyError as exc:
        await audit_request(request, "auth.password_change", success=False, detail={"error": str(exc)})
        raise HTTPException(400, str(exc))
    await audit_request(request, "auth.password_change")
    return {"changed": True, "other_sessions_revoked": True}


# ------------------------------------------------------------------ two-factor authentication (own account)

def _interactive(principal: Principal) -> None:
    if principal.auth != "session":
        raise HTTPException(403, "two-factor settings require an interactive session")


async def _tf_run(fn, *args):
    try:
        return await asyncio.to_thread(fn, *args)
    except TwoFactorError as exc:
        raise HTTPException(400, str(exc))


@router.get("/auth/2fa")
async def two_factor_status(request: Request, principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    return await _run(request.app.state.two_factor.status, principal.user_id)


@router.post("/auth/2fa/setup")
async def two_factor_setup(request: Request, response: Response, body: TwoFactorSetupIn,
                           principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    _interactive(principal)
    if not await asyncio.to_thread(_auth(request).verify_password, principal.user_id, body.password):
        await audit_request(request, "auth.2fa_setup", success=False, detail={"error": "wrong password"})
        raise HTTPException(400, "password is incorrect")
    out = await _tf_run(request.app.state.two_factor.begin_setup, principal.user_id, principal.username)
    await audit_request(request, "auth.2fa_setup")
    response.headers["Cache-Control"] = "no-store"
    return out


@router.post("/auth/2fa/enable")
async def two_factor_enable(request: Request, response: Response, body: TwoFactorCodeIn,
                            principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    _interactive(principal)
    try:
        codes = await asyncio.to_thread(request.app.state.two_factor.confirm_setup, principal.user_id, body.code)
    except TwoFactorError as exc:
        await audit_request(request, "auth.2fa_enable", success=False, detail={"error": str(exc)})
        raise HTTPException(400, str(exc))
    await audit_request(request, "auth.2fa_enable")
    response.headers["Cache-Control"] = "no-store"
    return {"enabled": True, "recovery_codes": codes}


async def _confirm_both(request: Request, principal: Principal, body: TwoFactorConfirmIn, action: str) -> None:
    ok_pw = await asyncio.to_thread(_auth(request).verify_password, principal.user_id, body.password)
    ok_code = ok_pw and await asyncio.to_thread(request.app.state.two_factor.verify, principal.user_id, body.code,
                                                client_ip(request)) is not None
    if not (ok_pw and ok_code):
        await audit_request(request, action, success=False, detail={"error": "wrong password or code"})
        raise HTTPException(400, "password or code is incorrect")


@router.post("/auth/2fa/disable")
async def two_factor_disable(request: Request, body: TwoFactorConfirmIn,
                             principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    _interactive(principal)
    await _confirm_both(request, principal, body, "auth.2fa_disable")
    await asyncio.to_thread(request.app.state.two_factor.disable, principal.user_id)
    await audit_request(request, "auth.2fa_disable")
    return {"enabled": False}


@router.post("/auth/2fa/recovery-codes")
async def two_factor_new_codes(request: Request, response: Response, body: TwoFactorConfirmIn,
                               principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    _interactive(principal)
    await _confirm_both(request, principal, body, "auth.2fa_recovery_codes")
    codes = await _tf_run(request.app.state.two_factor.regenerate_recovery, principal.user_id)
    await audit_request(request, "auth.2fa_recovery_codes")
    response.headers["Cache-Control"] = "no-store"
    return {"recovery_codes": codes}


@router.get("/auth/sessions")
async def my_sessions(request: Request, principal: Principal = Depends(require_authenticated)) -> list[dict[str, Any]]:
    rows = await _run(_auth(request).list_sessions, principal.user_id)
    for r in rows:
        r["current"] = r["id"] == principal.session_id
    return rows


@router.delete("/auth/sessions/{session_id}")
async def revoke_my_session(request: Request, session_id: int,
                            principal: Principal = Depends(require_authenticated)) -> dict[str, Any]:
    if not await _run(_auth(request).revoke_session, session_id, principal.user_id):
        raise HTTPException(404, "session not found")
    await audit_request(request, "auth.session_revoke", f"session:{session_id}")
    return {"revoked": session_id}


@router.get("/auth/login-history")
async def my_login_history(request: Request, limit: int = Query(50, ge=1, le=500),
                           principal: Principal = Depends(require_authenticated)) -> list[dict[str, Any]]:
    return await _run(_auth(request).login_history, principal.user_id, limit)


@router.get("/auth/tokens")
async def my_tokens(request: Request, principal: Principal = Depends(require("view"))) -> list[dict[str, Any]]:
    return await _run(_auth(request).list_tokens, principal.user_id)


@router.post("/auth/tokens", status_code=201)
async def create_token(request: Request, body: TokenIn, principal: Principal = Depends(require("view"))) -> dict:
    if principal.auth != "session":
        raise HTTPException(403, "API tokens can only be created from an interactive session")
    token, info = await _run(_auth(request).create_token, principal.user_id, body.name, body.role, body.days)
    await audit_request(request, "auth.token_create", f"token:{info['id']}", {"name": info["name"], "role": info["role"]})
    return {"token": token, "info": info, "note": "store this token now; it is not shown again"}


@router.delete("/auth/tokens/{token_id}")
async def revoke_token(request: Request, token_id: int, principal: Principal = Depends(require("view"))) -> dict:
    scope = None if principal.can("users.manage") else principal.user_id
    if not await _run(_auth(request).revoke_token, token_id, scope):
        raise HTTPException(404, "token not found")
    await audit_request(request, "auth.token_revoke", f"token:{token_id}")
    return {"revoked": token_id}


# ------------------------------------------------------------------ user management (admin)

@router.get("/users", dependencies=[Depends(require("users.manage"))])
async def list_users(request: Request) -> list[dict[str, Any]]:
    return await _run(_auth(request).list_users)


@router.post("/users", status_code=201, dependencies=[Depends(require("users.manage"))])
async def create_user(request: Request, body: UserIn) -> dict[str, Any]:
    user = await _run(_auth(request).create_user, body.username, body.password, body.role, body.must_change_password)
    await audit_request(request, "user.create", f"user:{user['id']}", {"username": user["username"], "role": user["role"]})
    return user


@router.patch("/users/{user_id}")
async def update_user(request: Request, user_id: int, body: UserPatch,
                      principal: Principal = Depends(require("users.manage"))) -> dict[str, Any]:
    if user_id == principal.user_id and (body.is_active is False or (body.role and body.role != principal.role)):
        raise HTTPException(400, "administrators cannot demote or disable themselves")
    user = await _run(_auth(request).update_user, user_id, role=body.role, is_active=body.is_active, unlock=body.unlock)
    await audit_request(request, "user.update", f"user:{user_id}", body.model_dump(exclude_none=True))
    return user


@router.delete("/users/{user_id}")
async def delete_user(request: Request, user_id: int, principal: Principal = Depends(require("users.manage"))) -> dict:
    if user_id == principal.user_id:
        raise HTTPException(400, "administrators cannot delete themselves")
    user = await _run(_auth(request).delete_user, user_id)
    await audit_request(request, "user.delete", f"user:{user_id}", {"username": user["username"]})
    return {"deleted": user_id}


@router.post("/users/{user_id}/password", dependencies=[Depends(require("users.manage"))])
async def reset_password(request: Request, user_id: int, body: ResetIn) -> dict[str, Any]:
    await _run(_auth(request).set_password, user_id, body.new_password, must_change=True)
    await audit_request(request, "user.password_reset", f"user:{user_id}")
    return {"reset": True, "must_change_password": True}


@router.delete("/users/{user_id}/2fa")
async def reset_user_two_factor(request: Request, user_id: int,
                                principal: Principal = Depends(require("users.manage"))) -> dict[str, Any]:
    """Lost phone: an administrator removes another user's 2FA (the user can enrol again after logging in)."""
    if user_id == principal.user_id:
        raise HTTPException(400, "use Settings & Akun to change your own two-factor authentication")
    user = await _run(_auth(request).get_user, user_id)
    await asyncio.to_thread(request.app.state.two_factor.disable, user_id)
    await audit_request(request, "user.2fa_reset", f"user:{user_id}", {"username": user["username"]})
    return {"reset": True}


@router.get("/users/{user_id}/sessions", dependencies=[Depends(require("users.manage"))])
async def user_sessions(request: Request, user_id: int) -> list[dict[str, Any]]:
    return await _run(_auth(request).list_sessions, user_id)


@router.delete("/users/{user_id}/sessions/{session_id}", dependencies=[Depends(require("users.manage"))])
async def revoke_user_session(request: Request, user_id: int, session_id: int) -> dict[str, Any]:
    if not await _run(_auth(request).revoke_session, session_id, user_id):
        raise HTTPException(404, "session not found")
    await audit_request(request, "user.session_revoke", f"session:{session_id}")
    return {"revoked": session_id}


# ------------------------------------------------------------------ security center

@router.get("/security/audit", dependencies=[Depends(require("audit.view"))])
async def audit_log(request: Request, action: str | None = Query(None, max_length=64),
                    user_id: int | None = None, hours: int | None = Query(None, ge=1, le=24 * 400),
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> list[dict[str, Any]]:
    since = time.time() - hours * 3600 if hours else None
    return await asyncio.to_thread(request.app.state.audit.query, action=action, user_id=user_id, since=since,
                                   limit=limit, offset=offset)


@router.get("/security/login-history", dependencies=[Depends(require("audit.view"))])
async def login_history(request: Request, limit: int = Query(100, ge=1, le=1000)) -> list[dict[str, Any]]:
    return await _run(_auth(request).login_history, None, limit)


@router.get("/security/summary", dependencies=[Depends(require("audit.view"))])
async def security_summary(request: Request) -> dict[str, Any]:
    auth = _auth(request)
    users = await _run(auth.list_users)
    return {
        "users": len(users),
        "admins": sum(1 for u in users if u["role"] == "admin" and u["is_active"]),
        "locked_accounts": [u["username"] for u in users if u["locked"]],
        "must_change_password": [u["username"] for u in users if u["must_change_password"]],
        "active_sessions": len(await _run(auth.list_sessions)),
        "failed_logins_24h_by_ip": await _run(auth.failed_logins_since, time.time() - 86400),
        "network_vs_app_auth": "VPN/LAN access grants no NEXUS rights; every API call requires a NEXUS login or token.",
    }
