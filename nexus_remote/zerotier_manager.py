"""ZeroTier adapter using the official `zerotier-cli -j` (local node) and the
ZeroTier Central API (network members, authorization) when an API token has
been stored in NEXUS's encrypted SecretStore. Tokens never appear in code,
config files, logs or API responses.

Actions (join/leave a network, authorize members) are explicit administrator
operations exposed by the API layer; status checks never change anything."""
from __future__ import annotations

import json
from typing import Any

from core.commands import CommandError, CommandNotFound
from nexus_remote.base import (DISCONNECTED, ERROR, FAIL, NOT_CONFIGURED, PASS, WARNING, AdapterStatus,
                               DependencyInfo, RemoteAdapter, TestResult, summarize)
from nexus_remote.connection_health import nexus_on_address
from nexus_remote.zerotier_central import NETWORK_RE, TOKEN_SECRET, CentralError, ZeroTierCentral


class ZeroTierAdapter(RemoteAdapter):
    method = "zerotier"
    title = "ZeroTier"
    full_network = True
    official_docs = "https://docs.zerotier.com"

    async def dependencies(self) -> DependencyInfo:
        try:
            ver = (await self.run("zerotier-cli", "-v", timeout=5, check=False)).stdout.strip()
        except CommandNotFound:
            return DependencyInfo(False, notes=["zerotier-one is not installed"])
        r = await self.run("systemctl", "is-active", "zerotier-one", timeout=5, check=False)
        return DependencyInfo(True, "zerotier-cli", ver or None, "zerotier-one", r.stdout.strip() == "active")

    async def _json(self, *args: str) -> Any:
        r = await self.run("zerotier-cli", "-j", *args, timeout=8, check=False)
        text = (r.stdout or "").strip()
        if r.returncode != 0 or not text.startswith(("{", "[")):
            raise CommandError((text or r.stderr or f"rc={r.returncode}").strip()[:300])
        return json.loads(text)

    def central(self) -> ZeroTierCentral | None:
        store = self.context.get("secrets")
        token = store.get(TOKEN_SECRET) if store is not None else None
        return ZeroTierCentral(token, self.config.get("central_edition", "legacy")) if token else None

    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = await self._local_status(nexus_port, nexus_host)
        await self._add_central(st)
        return st

    async def _add_central(self, st: AdapterStatus) -> None:
        """Member list and authorization from ZeroTier Central (informational; never changes the state)."""
        nwid = self.config.get("network_id")
        try:
            central = self.central()
        except CentralError as exc:
            st.tests.append(TestResult("central_api", FAIL, "ZeroTier Central API reachable with the stored token",
                                       "HTTP 200", str(exc)))
            return
        if central is None or not nwid:
            st.details["central"] = {"configured": False,
                                     "reason": "no API token stored" if central is None else "no network_id set"}
            return
        try:
            net = await central.network(nwid)
            members = await central.members(nwid)
        except CentralError as exc:
            st.details["central"] = {"configured": True, "error": str(exc)}
            st.tests.append(TestResult("central_api", FAIL, "ZeroTier Central API reachable with the stored token",
                                       "HTTP 200", str(exc),
                                       recommendation="check the token and the network id in Remote Access settings"))
            return
        st.details["central"] = {"configured": True, "edition": central.edition, "network": net,
                                 "members": members}
        st.details["devices"] = [{"node_id": m["node_id"], "name": m["name"] or m["description"], "os": None,
                                  "ip": (m["ips"] or [None])[0], "online": m["online"], "authorized": m["authorized"]}
                                 for m in members if m["node_id"]]
        st.tests.append(TestResult("central_api", PASS, "ZeroTier Central API reachable with the stored token",
                                   "HTTP 200", f"network {net.get('name') or nwid}: {len(members)} members, "
                                   f"{sum(m['authorized'] for m in members)} authorized"))
        own = (st.details.get("node_id") or "")
        if own:
            me = next((m for m in members if m["node_id"] == own), None)
            st.tests.append(TestResult(
                "central_membership", PASS if me and me["authorized"] else FAIL,
                "this server is an authorized member in Central", "authorized = true",
                "not a member" if not me else f"authorized = {me['authorized']}",
                recommendation="" if me and me["authorized"] else "authorize this server's node in Remote Access → ZeroTier"))

    async def join(self, network_id: str) -> dict:
        if not NETWORK_RE.fullmatch(network_id or ""):
            raise ValueError("network id must be 16 lowercase hex characters")
        r = await self.run("zerotier-cli", "join", network_id, timeout=15, check=False)
        return {"ok": r.returncode == 0 and "200" in (r.stdout or ""), "output": (r.stdout or r.stderr).strip()[:300]}

    async def leave(self, network_id: str) -> dict:
        if not NETWORK_RE.fullmatch(network_id or ""):
            raise ValueError("network id must be 16 lowercase hex characters")
        r = await self.run("zerotier-cli", "leave", network_id, timeout=15, check=False)
        return {"ok": r.returncode == 0 and "200" in (r.stdout or ""), "output": (r.stdout or r.stderr).strip()[:300]}

    async def _local_status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = AdapterStatus(self.method, ERROR)
        try:
            info = await self._json("info")
        except CommandNotFound:
            st.state, st.error = NOT_CONFIGURED, "zerotier-one is not installed"
            return st
        except (CommandError, ValueError) as exc:
            msg = str(exc)
            st.error = msg
            if "authtoken" in msg.lower() or "permission" in msg.lower():
                st.tests.append(TestResult("service", WARNING, "zerotier-one reachable", "info returned", msg,
                                           recommendation="NEXUS needs read access to the ZeroTier auth token "
                                                          "(service user in group 'zerotier-one' or token copy)"))
            else:
                st.state = DISCONNECTED
                st.tests.append(TestResult("service", FAIL, "zerotier-one reachable", "info returned", msg,
                                           recommendation="sudo systemctl start zerotier-one"))
            return st

        st.tests.append(TestResult("service", PASS, "zerotier-one reachable", "info returned",
                                   f"node {info.get('address')} version {info.get('version')}"))
        st.tests.append(TestResult("service_online", PASS if info.get("online") else FAIL,
                                   "node online with ZeroTier roots", "online = true", f"online = {info.get('online')}"))
        try:
            networks = await self._json("listnetworks")
        except (CommandError, ValueError) as exc:
            networks, st.error = [], str(exc)
        want = self.config.get("network_id")
        if want:
            networks = [n for n in networks if n.get("nwid") == want]
        st.details = {"node_id": info.get("address"), "version": info.get("version"), "online": info.get("online"),
                      "configured_network_id": want,
                      "networks": [{"nwid": n.get("nwid"), "name": n.get("name"), "status": n.get("status"),
                                    "type": n.get("type"), "device": n.get("portDeviceName"),
                                    "addresses": n.get("assignedAddresses") or []} for n in networks]}
        if not networks:
            st.state = NOT_CONFIGURED
            st.error = f"not joined to network {want}" if want else "not joined to any ZeroTier network"
            return st
        ok_nets = [n for n in networks if n.get("status") == "OK"]
        st.authenticated = bool(ok_nets)
        denied = [n for n in networks if n.get("status") == "ACCESS_DENIED"]
        st.tests.append(TestResult(
            "network_authorized", PASS if ok_nets else FAIL, "member authorized on the network", "status OK",
            ", ".join(f"{n.get('nwid')}={n.get('status')}" for n in networks),
            recommendation="authorize this node in ZeroTier Central" if denied else ""))
        st.addresses = [a.split("/")[0] for n in ok_nets for a in (n.get("assignedAddresses") or [])]
        try:
            peers = await self._json("peers")
            leaves = [p for p in peers if p.get("role") == "LEAF"]
            direct = [p for p in leaves if any(path.get("active") for path in p.get("paths") or [])]
            st.details["peers"] = len(leaves)
            st.tests.append(TestResult("peer_paths", PASS if direct else WARNING, "active path to another member",
                                       ">= 1 member with an active path", f"{len(direct)}/{len(leaves)} with active path",
                                       evidence=", ".join(f"{p.get('address')}:{p.get('latency')}ms" for p in direct[:5])))
            lat = [p.get("latency") for p in direct if isinstance(p.get("latency"), (int, float)) and p["latency"] >= 0]
            st.latency_ms = min(lat) if lat else None
        except (CommandError, ValueError) as exc:
            st.tests.append(TestResult("peer_paths", WARNING, "active path to another member", "", "unknown", str(exc)))
        v4 = [a for a in st.addresses if ":" not in a]
        if v4:
            st.tests.append(await nexus_on_address(v4[0], nexus_port, nexus_host, self.context.get("vpn_listen")))
        st.state = summarize(st.tests, {"service", "service_online", "network_authorized"} | ({"nexus_api"} if v4 else set()))
        return st

    def guide(self) -> list[str]:
        return [
            "Create a network in ZeroTier Central (my.zerotier.com); note the 16-digit network ID and set it in NEXUS.",
            "Install ZeroTier on Ubuntu with the official package from zerotier.com/download (administrator, root).",
            "Let NEXUS use the local service: `sudo usermod -aG zerotier-one <nexus-user>` or copy the auth token to "
            "~/.zeroTierOneAuthToken (0600) of the NEXUS user; otherwise run `sudo zerotier-cli join <network-id>`.",
            "Optional: create a Central API token (Legacy Central: personal token; New Central: service account, paid "
            "plan) and store it in NEXUS (encrypted). NEXUS can then list members and authorize devices.",
            "Android: install the official ZeroTier One app, join the same network, authorize it (NEXUS or Central).",
            "Bind NEXUS to the ZeroTier address only after the ACL/flow rules restrict who may reach it; the NEXUS "
            "login is always required.",
        ]
