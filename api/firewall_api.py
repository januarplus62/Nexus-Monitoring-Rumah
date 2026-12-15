"""Firewall Management API (spec section 7). Changes need `firewall.manage` (administrators); reading needs `view`."""
from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from firewall.firewall_manager import FirewallError
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/firewall", tags=["firewall"])


class RuleIn(BaseModel):
    action: Literal["block", "allow"] = "block"
    target_type: Literal["mac", "ip", "cidr"]
    target: str = Field(..., min_length=2, max_length=64)
    direction: Literal["in", "both"] = "in"
    name: str | None = Field(None, max_length=80)
    comment: str | None = Field(None, max_length=300)
    enabled: bool = True


class RulePatch(BaseModel):
    enabled: bool | None = None
    name: str | None = Field(None, max_length=80)
    comment: str | None = Field(None, max_length=300)
    direction: Literal["in", "both"] | None = None


def _fm(request: Request):
    return request.app.state.firewall


def _protect(request: Request) -> list[str]:
    """The administrator's own connection is never blocked by the change they make."""
    ip = request.client.host if request.client else None
    return [ip] if ip else []


async def _guard(coro):
    try:
        return await coro
    except FirewallError as exc:
        detail: Any = str(exc) if not exc.refused else {"message": str(exc), "refused": exc.refused}
        raise HTTPException(exc.status, detail)


async def _thread(fn, *args):
    return await _guard(asyncio.to_thread(fn, *args))


@router.get("/status", dependencies=[Depends(require("view"))])
async def status(request: Request) -> dict[str, Any]:
    return await _guard(_fm(request).status())


@router.get("/rules", dependencies=[Depends(require("view"))])
async def rules(request: Request) -> dict[str, Any]:
    fm = _fm(request)
    items = await _thread(fm.list_rules)
    return {"rules": items, "warnings": await _thread(fm.warnings)}


@router.post("/rules", status_code=201, dependencies=[Depends(require("firewall.manage"))])
async def create_rule(request: Request, body: RuleIn) -> dict[str, Any]:
    principal = request.state.principal
    rule = await _thread(_fm(request).create, body.model_dump(), principal.user_id)
    await audit_request(request, "firewall.rule_create", f"firewall:{rule['id']}",
                        {k: rule[k] for k in ("action", "target_type", "target", "direction", "enabled")})
    return rule


@router.patch("/rules/{rule_id}", dependencies=[Depends(require("firewall.manage"))])
async def update_rule(request: Request, rule_id: int, body: RulePatch) -> dict[str, Any]:
    data = body.model_dump(exclude_none=True)
    rule = await _thread(_fm(request).update, rule_id, data)
    await audit_request(request, "firewall.rule_update", f"firewall:{rule_id}", {**data, "target": rule["target"]})
    return rule


@router.delete("/rules/{rule_id}", dependencies=[Depends(require("firewall.manage"))])
async def delete_rule(request: Request, rule_id: int) -> dict[str, Any]:
    rule = await _thread(_fm(request).delete, rule_id)
    await audit_request(request, "firewall.rule_delete", f"firewall:{rule_id}",
                        {"target": rule["target"], "was_applied": rule["applied"]})
    return {"deleted": rule_id, "note": "still active in the kernel until the next apply" if rule["applied"] else None}


@router.post("/check", dependencies=[Depends(require("firewall.manage"))])
async def check(request: Request) -> dict[str, Any]:
    return await _guard(_fm(request).check(_protect(request)))


@router.post("/apply", dependencies=[Depends(require("firewall.manage"))])
async def apply(request: Request) -> dict[str, Any]:
    fm = _fm(request)
    try:
        res = await fm.apply(_protect(request))
    except FirewallError as exc:
        await audit_request(request, "firewall.apply", detail={"error": str(exc), "refused": exc.refused}, success=False)
        detail: Any = str(exc) if not exc.refused else {"message": str(exc), "refused": exc.refused}
        raise HTTPException(exc.status, detail)
    await audit_request(request, "firewall.apply", detail={"rules": res["applied"], "timeout": res["timeout"]})
    return res


@router.post("/confirm", dependencies=[Depends(require("firewall.manage"))])
async def confirm(request: Request) -> dict[str, Any]:
    res = await _guard(_fm(request).confirm())
    await audit_request(request, "firewall.confirm", detail=res)
    return res


@router.post("/rollback", dependencies=[Depends(require("firewall.manage"))])
async def rollback(request: Request) -> dict[str, Any]:
    res = await _guard(_fm(request).rollback())
    await audit_request(request, "firewall.rollback", detail=res)
    return res


@router.get("/history", dependencies=[Depends(require("view"))])
async def history(request: Request) -> list[dict[str, Any]]:
    return await _thread(_fm(request).history)
