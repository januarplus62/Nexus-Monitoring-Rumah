"""Remote-access management actions (Tahap 10): ZeroTier, WireGuard, Cloudflare Tunnel, Cost Center.

Every endpoint needs `remote.manage` (administrator) and is audited. Secrets
(API tokens, tunnel tokens, private/preshared keys) are accepted write-only and
never returned, except the one-time device configuration of a new WireGuard
peer, which the administrator downloads once (responses are `no-store`).
Nothing here runs root commands: activating WireGuard, installing packages or
changing the firewall stays with the administrator (commands are shown).
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from core.commands import CommandError, CommandNotFound
from database.models import SettingsRepo
from nexus_remote import wireguard_config as wgc
from nexus_remote.cloudflare_tunnel import TOKEN_SECRET as CF_TOKEN, TunnelTokenError, parse_token
from nexus_remote.remote_manager import METHODS
from nexus_remote.wireguard_setup import WireGuardSetupError
from nexus_remote.zerotier_central import TOKEN_SECRET as ZT_TOKEN, CentralError, ZeroTierCentral, valid_token
from security.audit import audit_request
from security.authorization import require

router = APIRouter(prefix="/api/remote", dependencies=[Depends(require("remote.manage"))])


class TokenIn(BaseModel):
    token: str = Field(min_length=16, max_length=4096)


def _rm(request: Request):
    return request.app.state.remote_manager


def _cfg(request: Request, method: str) -> dict[str, Any]:
    return _rm(request).connection(method)["config"]


# ===================================================================== ZeroTier
class MemberPatch(BaseModel):
    authorized: bool | None = None
    name: str | None = Field(None, max_length=64)


class JoinIn(BaseModel):
    network_id: str | None = Field(None, pattern=r"^[0-9a-f]{16}$")


def _central(request: Request) -> tuple[ZeroTierCentral, str]:
    cfg = _cfg(request, "zerotier")
    if not cfg.get("network_id"):
        raise HTTPException(409, "set the ZeroTier network id first")
    token = request.app.state.secrets.get(ZT_TOKEN)
    if not token:
        raise HTTPException(409, "no ZeroTier Central API token stored")
    return ZeroTierCentral(token, cfg.get("central_edition", "legacy")), cfg["network_id"]


def _central_error(exc: CentralError) -> HTTPException:
    # 424: a dependency (ZeroTier Central) failed; 401 stays reserved for NEXUS's own authentication
    return HTTPException(424 if exc.status in (401, 403) or exc.status is None or exc.status >= 500 else 400, str(exc))


@router.put("/zerotier/token")
async def zerotier_set_token(request: Request, body: TokenIn):
    try:
        token = valid_token(body.token)
    except CentralError as exc:
        raise HTTPException(400, str(exc)) from None
    cfg = _cfg(request, "zerotier")
    verified, detail = None, "stored; set the network id to verify it"
    if cfg.get("network_id"):
        try:
            net = await ZeroTierCentral(token, cfg.get("central_edition", "legacy")).network(cfg["network_id"])
            verified, detail = True, f"verified: network {net.get('name') or cfg['network_id']}"
        except CentralError as exc:
            raise HTTPException(424, f"token not stored: {exc}") from None
    request.app.state.secrets.set(ZT_TOKEN, token)
    await audit_request(request, "remote.secret_set", "zerotier.central_token", {"verified": verified})
    return {"stored": True, "verified": verified, "detail": detail}


@router.delete("/zerotier/token")
async def zerotier_delete_token(request: Request):
    removed = request.app.state.secrets.delete(ZT_TOKEN)
    await audit_request(request, "remote.secret_delete", "zerotier.central_token", {"removed": removed})
    return {"removed": removed}


@router.get("/zerotier/members")
async def zerotier_members(request: Request):
    central, nwid = _central(request)
    try:
        net = await central.network(nwid)
        members = await central.members(nwid)
    except CentralError as exc:
        raise _central_error(exc) from None
    return {"network": net, "members": members}


@router.patch("/zerotier/members/{node_id}")
async def zerotier_update_member(request: Request, node_id: str, body: MemberPatch):
    central, nwid = _central(request)
    try:
        member = await central.update_member(nwid, node_id, body.authorized, body.name)
    except CentralError as exc:
        raise _central_error(exc) from None
    await audit_request(request, "remote.zerotier_member", f"{nwid}:{node_id}",
                        body.model_dump(exclude_none=True))
    return member


async def _zerotier_cli(request: Request, action: str, body: JoinIn):
    nwid = body.network_id or _cfg(request, "zerotier").get("network_id")
    if not nwid:
        raise HTTPException(409, "set the ZeroTier network id first")
    adapter = _rm(request).adapter("zerotier")
    try:
        result = await (adapter.join(nwid) if action == "join" else adapter.leave(nwid))
    except CommandNotFound:
        raise HTTPException(424, "zerotier-one is not installed (administrator: official package from zerotier.com)") \
            from None
    except CommandError as exc:
        raise HTTPException(424, f"zerotier-cli failed: {exc}"[:300]) from None
    await audit_request(request, f"remote.zerotier_{action}", nwid, {"ok": result["ok"]}, success=result["ok"])
    if not result["ok"]:
        raise HTTPException(424, f"zerotier-cli {action} failed: {result['output'] or 'no output'}")
    return result


@router.post("/zerotier/join")
async def zerotier_join(request: Request, body: JoinIn):
    return await _zerotier_cli(request, "join", body)


@router.post("/zerotier/leave")
async def zerotier_leave(request: Request, body: JoinIn):
    return await _zerotier_cli(request, "leave", body)


# ===================================================================== WireGuard
class WgServerIn(BaseModel):
    interface: str | None = Field(None, max_length=15)
    address: str | None = Field(None, max_length=43)
    listen_port: int | None = Field(None, ge=1, le=65535)
    endpoint_host: str | None = Field(None, max_length=253)
    endpoint_port: int | None = Field(None, ge=1, le=65535)
    lan_access: bool | None = None
    lan_subnets: list[str] | None = Field(None, max_length=8)
    lan_interface: str | None = Field(None, max_length=15)
    dns: list[str] | None = Field(None, max_length=4)
    keepalive: int | None = Field(None, ge=0, le=600)


class PeerIn(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    public_key: str | None = Field(None, max_length=64)
    address: str | None = Field(None, max_length=15)
    notes: str | None = Field(None, max_length=500)


class PeerPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=48)
    enabled: bool | None = None
    notes: str | None = Field(None, max_length=500)


class RotateIn(BaseModel):
    public_key: str | None = Field(None, max_length=64)


def _wg(request: Request):
    return request.app.state.wireguard


def _wg_error(exc: Exception) -> HTTPException:
    return HTTPException(400, str(exc))


@router.get("/wireguard/server")
async def wireguard_state(request: Request):
    wg = _wg(request)
    return {**wg.state(), "commands": wg.activation_commands()}


@router.put("/wireguard/server")
async def wireguard_configure(request: Request, body: WgServerIn):
    wg = _wg(request)
    try:
        state = await wg.configure(body.model_dump(exclude_none=True))
    except (wgc.WireGuardConfigError, WireGuardSetupError) as exc:
        raise _wg_error(exc) from None
    # the observation adapter follows the managed interface
    cfg = {**_cfg(request, "wireguard"), "interface": state["settings"]["interface"]}
    _rm(request).update("wireguard", config=cfg)
    await audit_request(request, "remote.wireguard_server", state["settings"]["interface"],
                        {k: v for k, v in body.model_dump(exclude_none=True).items()})
    return {**state, "commands": wg.activation_commands()}


@router.post("/wireguard/server/rotate-key")
async def wireguard_rotate_server(request: Request):
    try:
        state = _wg(request).rotate_server_key()
    except WireGuardSetupError as exc:
        raise _wg_error(exc) from None
    await audit_request(request, "remote.wireguard_server_rotate", state["settings"]["interface"])
    return state


@router.post("/wireguard/peers")
async def wireguard_add_peer(request: Request, body: PeerIn):
    try:
        res = _wg(request).add_peer(body.name, body.public_key, body.address, body.notes)
    except (wgc.WireGuardConfigError, WireGuardSetupError) as exc:
        raise _wg_error(exc) from None
    await audit_request(request, "remote.wireguard_peer_add", res["peer"]["name"],
                        {"address": res["peer"]["address"], "key_origin": res["peer"]["key_origin"]})
    return res


@router.patch("/wireguard/peers/{peer_id}")
async def wireguard_update_peer(request: Request, peer_id: int, body: PeerPatch):
    try:
        peer = _wg(request).update_peer(peer_id, body.name, body.enabled, body.notes)
    except KeyError:
        raise HTTPException(404, "peer not found") from None
    except WireGuardSetupError as exc:
        raise _wg_error(exc) from None
    await audit_request(request, "remote.wireguard_peer_update", peer["name"], body.model_dump(exclude_none=True))
    return peer


@router.post("/wireguard/peers/{peer_id}/rotate")
async def wireguard_rotate_peer(request: Request, peer_id: int, body: RotateIn):
    try:
        res = _wg(request).rotate_peer(peer_id, body.public_key)
    except KeyError:
        raise HTTPException(404, "peer not found") from None
    except (wgc.WireGuardConfigError, WireGuardSetupError) as exc:
        raise _wg_error(exc) from None
    await audit_request(request, "remote.wireguard_peer_rotate", res["peer"]["name"])
    return res


@router.delete("/wireguard/peers/{peer_id}")
async def wireguard_delete_peer(request: Request, peer_id: int):
    try:
        peer = _wg(request).delete_peer(peer_id)
    except KeyError:
        raise HTTPException(404, "peer not found") from None
    await audit_request(request, "remote.wireguard_peer_delete", peer["name"], {"address": peer["address"]})
    return peer


@router.post("/wireguard/export")
async def wireguard_export(request: Request):
    try:
        res = _wg(request).export_server_config()
    except WireGuardSetupError as exc:
        raise _wg_error(exc) from None
    await audit_request(request, "remote.wireguard_export", res["path"], {"peers": res["peers"]})
    return res


@router.get("/wireguard/validate")
async def wireguard_validate(request: Request):
    return {"checks": await _wg(request).validate()}


# ===================================================================== Cloudflare
@router.put("/cloudflare/token")
async def cloudflare_set_token(request: Request, body: TokenIn):
    try:
        info = parse_token(body.token)
    except TunnelTokenError as exc:
        raise HTTPException(400, str(exc)) from None
    request.app.state.secrets.set(CF_TOKEN, body.token.strip())
    request.app.state.cloudflared.reconcile()
    await audit_request(request, "remote.secret_set", "cloudflare.tunnel_token", {"tunnel_id": info["tunnel_id"]})
    return {"stored": True, **info}


@router.delete("/cloudflare/token")
async def cloudflare_delete_token(request: Request):
    removed = request.app.state.secrets.delete(CF_TOKEN)
    request.app.state.cloudflared.reconcile()
    await audit_request(request, "remote.secret_delete", "cloudflare.tunnel_token", {"removed": removed})
    return {"removed": removed}


@router.get("/cloudflare/connector")
async def cloudflare_connector(request: Request):
    token = request.app.state.secrets.get(CF_TOKEN)
    info = None
    if token:
        try:
            info = parse_token(token)
        except TunnelTokenError:
            info = {"error": "stored token is not valid"}
    listen = request.app.state.proxy_cloudflare
    return {"token_stored": token is not None, "token": info, "connector": request.app.state.cloudflared.status(),
            "origin": f"http://{listen[0]}:{listen[1]}" if listen else None,
            "policy": request.app.state.cf_policy.describe()}


@router.post("/cloudflare/restart")
async def cloudflare_restart(request: Request):
    sup = request.app.state.cloudflared
    if not sup.status()["managed"]:
        raise HTTPException(409, "NEXUS does not manage the connector (enable 'managed' first)")
    await sup._terminate()
    sup.reconcile()
    await audit_request(request, "remote.cloudflare_restart", "cloudflared")
    return {"restarting": True}


# ===================================================================== Cost Center
COST_FACTS = {
    "tailscale": {"needs_domain": False, "needs_vps": False, "needs_public_ip": False,
                  "third_party": "Tailscale Inc. (coordination server, DERP relays)",
                  "pricing_url": "https://tailscale.com/pricing"},
    "zerotier": {"needs_domain": False, "needs_vps": False, "needs_public_ip": False,
                 "third_party": "ZeroTier Inc. (Central controller, root servers)",
                 "pricing_url": "https://www.zerotier.com/pricing/"},
    "wireguard": {"needs_domain": False, "needs_vps": "only if the site has no reachable public IP (CGNAT)",
                  "needs_public_ip": True, "third_party": "none (self-hosted); optional DDNS provider",
                  "pricing_url": None},
    "cloudflare": {"needs_domain": True, "needs_vps": False, "needs_public_ip": False,
                   "third_party": "Cloudflare (DNS, tunnel, Access)",
                   "pricing_url": "https://www.cloudflare.com/plans/zero-trust-services/"},
    "https": {"needs_domain": True, "needs_vps": False, "needs_public_ip": True,
              "third_party": "certificate authority (e.g. Let's Encrypt); optional DDNS", "pricing_url": None},
}


class CostIn(BaseModel):
    plan: str | None = Field(None, max_length=64)
    monthly_cost: float | None = Field(None, ge=0, le=1_000_000_000)
    currency: str | None = Field(None, pattern=r"^[A-Z]{3}$")
    free_tier: bool | None = None
    terms_checked_at: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    usage_type: str | None = Field(None, pattern=r"^(personal|organization|commercial)$")
    notes: str | None = Field(None, max_length=500)


@router.get("/costs")
async def costs(request: Request):
    entered = SettingsRepo(request.app.state.engine.db).get("remote.costs", {}) or {}
    conns = {c["method"]: c for c in _rm(request).connections()}
    rows, totals = [], {}
    for m in METHODS:
        e = entered.get(m, {})
        if e.get("monthly_cost") is not None and conns[m]["enabled"]:
            totals[e.get("currency") or "?"] = totals.get(e.get("currency") or "?", 0) + e["monthly_cost"]
        rows.append({"method": m, "title": conns[m]["title"], "enabled": conns[m]["enabled"],
                     "status": conns[m]["status"], **COST_FACTS[m], "entered": e})
    return {"methods": rows, "monthly_total_enabled": totals,
            "note": "Costs and plan details are entered by the administrator from the providers' current terms; "
                    "NEXUS never buys services and does not guarantee that a plan stays free."}


@router.put("/costs/{method}")
async def set_cost(request: Request, method: str, body: CostIn):
    if method not in METHODS:
        raise HTTPException(404, "unknown method")
    repo = SettingsRepo(request.app.state.engine.db)
    entered = repo.get("remote.costs", {}) or {}
    entered[method] = {**body.model_dump(), "updated_at": time.time()}
    repo.set("remote.costs", entered)
    await audit_request(request, "remote.cost_update", method, body.model_dump(exclude_none=True))
    return entered[method]
