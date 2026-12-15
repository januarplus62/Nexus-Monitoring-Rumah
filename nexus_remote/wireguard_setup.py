"""WireGuard server/peer management (Tahap 10).

NEXUS prepares and validates; the administrator activates:
  * server settings and peers live in the database; the server private key and
    the per-peer preshared keys are AES-256-GCM encrypted (SecretStore / Cipher);
  * a device's private key is either generated on the device (preferred: NEXUS
    only receives its public key) or generated here and returned exactly once
    inside the device configuration, then forgotten;
  * `export_server_config` writes the wg-quick file into NEXUS's private data
    directory (0600); installing it into /etc/wireguard and bringing the
    interface up are root actions the administrator runs (commands are listed),
    so no configuration is ever activated without the administrator.
Private keys never appear in API listings, events or logs.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from core.commands import CommandError, CommandNotFound, run_command
from database.database import Database
from database.models import SettingsRepo
from nexus_remote import wireguard_config as wgc
from nexus_remote.base import FAIL, PASS, TEST_NOT_CONFIGURED, WARNING, TestResult
from security.encryption import Cipher
from security.secrets import SecretStore

log = logging.getLogger("nexus.remote.wireguard")

SETTINGS_KEY = "wireguard.server"
EXPORT_KEY = "wireguard.export"
SERVER_KEY_SECRET = "wireguard.server_private_key"


class WireGuardSetupError(ValueError):
    pass


class WireGuardSetup:
    def __init__(self, db: Database, secrets: SecretStore, cipher: Cipher, data_dir: Path, runner=None) -> None:
        self.db, self.secrets, self.cipher = db, secrets, cipher
        self.dir = Path(data_dir) / "wireguard"
        self.run = runner or run_command

    # ------------------------------------------------------------ settings
    def _raw_settings(self) -> dict[str, Any] | None:
        return SettingsRepo(self.db).get(SETTINGS_KEY)

    def settings(self) -> wgc.ServerSettings | None:
        raw = self._raw_settings()
        if not raw:
            return None
        return wgc.ServerSettings(**{k: v for k, v in raw.items() if k in wgc.ServerSettings().__dict__})

    def server_public_key(self) -> str | None:
        raw = self._raw_settings() or {}
        return raw.get("_public_key")

    def state(self) -> dict[str, Any]:
        s = self.settings()
        exp = SettingsRepo(self.db).get(EXPORT_KEY)
        return {"configured": s is not None, "settings": s.as_dict() if s else None,
                "server_public_key": self.server_public_key(),
                "has_server_private_key": self.secrets.get(SERVER_KEY_SECRET) is not None if s else False,
                "peers": self.peers(), "export": exp,
                "export_current": bool(exp) and exp.get("sha256") == self._fingerprint(),
                "defaults": wgc.ServerSettings().as_dict()}

    async def local_networks(self, exclude_interface: str | None = None) -> list[str]:
        """Existing IPv4 networks on this host (the tunnel subnet must not collide with them)."""
        try:
            r = await self.run("ip", "-j", "addr", "show", timeout=5)
            links = json.loads(r.stdout or "[]")
        except (CommandError, CommandNotFound, ValueError):
            return []
        nets = []
        for ln in links:
            if not isinstance(ln, dict) or ln.get("ifname") in (exclude_interface, "lo"):
                continue
            for a in ln.get("addr_info", []):
                if a.get("family") == "inet":
                    nets.append(str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network))
        return nets

    async def configure(self, raw: dict[str, Any]) -> dict[str, Any]:
        current = self._raw_settings() or {}
        merged = {**{k: v for k, v in current.items() if not k.startswith("_")}, **raw}
        nets = await self.local_networks(exclude_interface=merged.get("interface") or "wg0")
        s = wgc.validate_settings(merged, nets)
        if current and str(ipaddress.ip_interface(current["address"]).network) != str(s.network):
            used = [p["address"] for p in self.peers()]
            outside = [a for a in used if ipaddress.ip_address(a) not in s.network]
            if outside:
                raise WireGuardSetupError(f"cannot change the tunnel subnet: peers use {', '.join(outside)}")
        priv = self.secrets.get(SERVER_KEY_SECRET)
        if not priv:
            priv = wgc.generate_private_key()
            self.secrets.set(SERVER_KEY_SECRET, priv)
            log.info("generated WireGuard server key pair (public key %s)", wgc.public_key(priv))
        SettingsRepo(self.db).set(SETTINGS_KEY, {**s.as_dict(), "_public_key": wgc.public_key(priv)})
        return self.state()

    def rotate_server_key(self) -> dict[str, Any]:
        if not self.settings():
            raise WireGuardSetupError("WireGuard server is not configured")
        priv = wgc.generate_private_key()
        self.secrets.set(SERVER_KEY_SECRET, priv)
        raw = self._raw_settings()
        raw["_public_key"] = wgc.public_key(priv)
        SettingsRepo(self.db).set(SETTINGS_KEY, raw)
        log.warning("WireGuard server key rotated: every device configuration must be updated")
        return self.state()

    # ------------------------------------------------------------ peers
    def peers(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT id, name, public_key, address, key_origin, enabled, notes, created_at, updated_at, "
                             "rotated_at, psk_enc IS NOT NULL AS has_psk FROM wireguard_peers ORDER BY address")
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"], d["has_psk"] = bool(d["enabled"]), bool(d["has_psk"])
            out.append(d)
        out.sort(key=lambda p: ipaddress.ip_address(p["address"]))
        return out

    def _peer(self, peer_id: int) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM wireguard_peers WHERE id = ?", (peer_id,))
        if not row:
            raise KeyError(peer_id)
        return dict(row)

    def _psk(self, row: dict[str, Any]) -> str | None:
        return self.cipher.decrypt_str(row["psk_enc"], f"wireguard:psk:{row['id']}") if row.get("psk_enc") else None

    def _require_ready(self) -> wgc.ServerSettings:
        s = self.settings()
        if not s:
            raise WireGuardSetupError("configure the WireGuard server first")
        if not s.endpoint_host:
            raise WireGuardSetupError("set the public endpoint (endpoint_host) first: devices need it to connect")
        return s

    def add_peer(self, name: str, public_key: str | None = None, address: str | None = None,
                 notes: str | None = None) -> dict[str, Any]:
        """Create a peer. Returns the device configuration ONCE (it contains the preshared key and, for a
        NEXUS-generated key pair, the device private key; neither can be shown again)."""
        s = self._require_ready()
        name = (name or "").strip()
        if not wgc.NAME_RE.fullmatch(name):
            raise WireGuardSetupError("name: 1-48 characters (letters, digits, space, _ . -)")
        if self.db.query_one("SELECT 1 FROM wireguard_peers WHERE name = ?", (name,)):
            raise WireGuardSetupError(f"a peer named {name!r} already exists")
        used = [p["address"] for p in self.peers()]
        addr = wgc.check_peer_address(s, address, used) if address else wgc.next_free_address(s, used)
        private = None
        if public_key:
            pub = wgc.valid_public_key(public_key)
            origin = "device"
        else:
            private = wgc.generate_private_key()
            pub = wgc.public_key(private)
            origin = "generated"
        if pub == self.server_public_key():
            raise WireGuardSetupError("a peer cannot use the server's public key")
        if self.db.query_one("SELECT 1 FROM wireguard_peers WHERE public_key = ?", (pub,)):
            raise WireGuardSetupError("this public key already belongs to another peer (keys must be unique)")
        psk = wgc.generate_preshared_key()
        now = time.time()
        with self.db.transaction() as conn:
            cur = conn.execute("INSERT INTO wireguard_peers (name, public_key, address, key_origin, enabled, notes, "
                               "created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                               (name, pub, addr, origin, (notes or "")[:500] or None, now, now))
            pid = cur.lastrowid
            conn.execute("UPDATE wireguard_peers SET psk_enc = ? WHERE id = ?",
                         (self.cipher.encrypt(psk, f"wireguard:psk:{pid}"), pid))
        peer = {"id": pid, "name": name, "address": addr}
        config = wgc.render_client_config(s, self.server_public_key(), peer, private, psk)
        log.info("WireGuard peer added: %s %s (key from %s)", name, addr, origin)
        return {"peer": self._public(pid), "client_config": config, "shown_once": True,
                "filename": f"{_slug(name)}.conf"}

    def rotate_peer(self, peer_id: int, public_key: str | None = None) -> dict[str, Any]:
        """New preshared key (and a new key pair, or the device's new public key). Returns the config once."""
        s = self._require_ready()
        row = self._peer(peer_id)
        private = None
        if public_key:
            pub, origin = wgc.valid_public_key(public_key), "device"
        elif row["key_origin"] == "generated":
            private = wgc.generate_private_key()
            pub, origin = wgc.public_key(private), "generated"
        else:
            raise WireGuardSetupError("this device generated its own key: paste its new public key to rotate")
        if self.db.query_one("SELECT 1 FROM wireguard_peers WHERE public_key = ? AND id != ?", (pub, peer_id)) \
                or pub == self.server_public_key():
            raise WireGuardSetupError("this public key is already in use (keys must be unique)")
        psk = wgc.generate_preshared_key()
        now = time.time()
        self.db.execute("UPDATE wireguard_peers SET public_key = ?, key_origin = ?, psk_enc = ?, rotated_at = ?, "
                        "updated_at = ? WHERE id = ?",
                        (pub, origin, self.cipher.encrypt(psk, f"wireguard:psk:{peer_id}"), now, now, peer_id))
        config = wgc.render_client_config(s, self.server_public_key(), row, private, psk)
        return {"peer": self._public(peer_id), "client_config": config, "shown_once": True,
                "filename": f"{_slug(row['name'])}.conf"}

    def update_peer(self, peer_id: int, name: str | None = None, enabled: bool | None = None,
                    notes: str | None = None) -> dict[str, Any]:
        self._peer(peer_id)
        sets, args = [], []
        if name is not None:
            name = name.strip()
            if not wgc.NAME_RE.fullmatch(name):
                raise WireGuardSetupError("name: 1-48 characters (letters, digits, space, _ . -)")
            if self.db.query_one("SELECT 1 FROM wireguard_peers WHERE name = ? AND id != ?", (name, peer_id)):
                raise WireGuardSetupError(f"a peer named {name!r} already exists")
            sets.append("name = ?"); args.append(name)
        if enabled is not None:
            sets.append("enabled = ?"); args.append(int(bool(enabled)))
        if notes is not None:
            sets.append("notes = ?"); args.append(notes[:500] or None)
        if sets:
            sets.append("updated_at = ?"); args.append(time.time())
            self.db.execute(f"UPDATE wireguard_peers SET {', '.join(sets)} WHERE id = ?", (*args, peer_id))
        return self._public(peer_id)

    def delete_peer(self, peer_id: int) -> dict[str, Any]:
        row = self._public(peer_id)
        self.db.execute("DELETE FROM wireguard_peers WHERE id = ?", (peer_id,))
        return row

    def _public(self, peer_id: int) -> dict[str, Any]:
        for p in self.peers():
            if p["id"] == peer_id:
                return p
        raise KeyError(peer_id)

    # ------------------------------------------------------------ server config
    def _server_peers(self) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self.db.query("SELECT * FROM wireguard_peers ORDER BY id")]
        return [{"name": r["name"], "public_key": r["public_key"], "address": r["address"],
                 "enabled": bool(r["enabled"]), "preshared_key": self._psk(r)} for r in rows]

    def _fingerprint(self) -> str | None:
        """Hash of everything that goes into the server file (to tell whether the export is current)."""
        s = self.settings()
        if not s:
            return None
        material = json.dumps({"s": s.as_dict(), "k": self.server_public_key(),
                               "p": [(p["public_key"], p["address"], p["enabled"]) for p in self.peers()]},
                              sort_keys=True)
        return hashlib.sha256(material.encode()).hexdigest()

    def export_server_config(self) -> dict[str, Any]:
        s = self.settings()
        if not s:
            raise WireGuardSetupError("configure the WireGuard server first")
        priv = self.secrets.get(SERVER_KEY_SECRET)
        if not priv:
            raise WireGuardSetupError("server private key missing; save the server settings again to generate one")
        text = wgc.render_server_config(s, priv, self._server_peers(), time.strftime("%Y-%m-%d %H:%M:%S %Z"))
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        path = self.dir / f"{s.interface}.conf"
        tmp = path.with_suffix(".conf.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, text.encode())
        finally:
            os.close(fd)
        os.replace(tmp, path)
        info = {"ts": time.time(), "path": str(path), "sha256": self._fingerprint(),
                "peers": sum(1 for p in self.peers() if p["enabled"])}
        SettingsRepo(self.db).set(EXPORT_KEY, info)
        log.info("WireGuard server configuration exported to %s (%d peers)", path, info["peers"])
        return {**info, "commands": self.activation_commands()}

    def activation_commands(self) -> list[dict[str, str]]:
        """Root commands for the administrator. NEXUS never runs them."""
        s = self.settings()
        if not s:
            return []
        path = self.dir / f"{s.interface}.conf"
        cmds = [
            {"why": "install wireguard-tools if `wg` is missing", "cmd": "sudo apt install wireguard-tools"},
            {"why": "install the reviewed configuration (root-only, 0600)",
             "cmd": f"sudo install -m 600 -o root -g root {path} /etc/wireguard/{s.interface}.conf"},
            {"why": "allow the WireGuard UDP port in UFW (UFW is active on this host)",
             "cmd": f"sudo ufw allow {s.listen_port}/udp comment 'NEXUS WireGuard'"},
            {"why": "first activation (also starts at boot)", "cmd": f"sudo systemctl enable --now wg-quick@{s.interface}"},
            {"why": "after later peer changes: apply without dropping connections",
             "cmd": f"sudo bash -c 'wg syncconf {s.interface} <(wg-quick strip {s.interface})'"},
            {"why": "router: forward the port to this server",
             "cmd": f"UDP {s.endpoint_port or s.listen_port} (WAN) -> this server's LAN IP, port {s.listen_port}"},
        ]
        if s.lan_access:
            cmds += [
                {"why": "LAN access: enable IPv4 forwarding (persistent)",
                 "cmd": "echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/90-nexus-wireguard.conf && "
                        "sudo sysctl --system"},
                *({"why": f"LAN access: let UFW forward tunnel traffic to {n}",
                   "cmd": f"sudo ufw route allow in on {s.interface} out on {s.lan_interface} to {n}"}
                  for n in s.lan_subnets),
            ]
        return cmds

    # ------------------------------------------------------------ validation
    async def validate(self) -> list[dict[str, Any]]:
        checks: list[TestResult] = []
        s = self.settings()
        if not s:
            return [TestResult("server_settings", TEST_NOT_CONFIGURED, "WireGuard server configured in NEXUS",
                               "settings saved", "not configured").as_dict()]
        priv = self.secrets.get(SERVER_KEY_SECRET)
        checks.append(TestResult("server_key", PASS if priv and wgc.public_key(priv) == self.server_public_key() else FAIL,
                                 "server key pair present and consistent", "private key matches public key",
                                 "ok" if priv else "missing"))
        try:
            wgc.validate_settings({k: v for k, v in s.as_dict().items()}, await self.local_networks(s.interface))
            checks.append(TestResult("subnet", PASS, "tunnel subnet does not collide with host networks",
                                     "no overlap", str(s.network)))
        except wgc.WireGuardConfigError as exc:
            checks.append(TestResult("subnet", FAIL, "tunnel subnet does not collide with host networks",
                                     "no overlap", str(exc)))
        checks.append(TestResult("endpoint", PASS if s.endpoint_host else FAIL, "public endpoint set",
                                 "public IP or DNS name", s.endpoint_host or "not set",
                                 recommendation="" if s.endpoint_host else
                                 "WireGuard needs a reachable UDP port: a public IP (not CGNAT) with port forwarding, "
                                 "or a VPS"))
        peers = self.peers()
        keys = [p["public_key"] for p in peers]
        addrs = [p["address"] for p in peers]
        dup = len(set(keys)) != len(keys) or len(set(addrs)) != len(addrs) or self.server_public_key() in keys
        checks.append(TestResult("unique_keys", FAIL if dup else PASS, "every peer has its own key and address",
                                 "no duplicates", f"{len(peers)} peers" + (" — duplicates found" if dup else "")))
        bad = [p["address"] for p in peers if ipaddress.ip_address(p["address"]) not in s.network]
        checks.append(TestResult("peer_addresses", FAIL if bad else PASS, "peer addresses inside the tunnel subnet",
                                 str(s.network), ", ".join(bad) or "all inside"))
        checks.append(TestResult("peers_enabled", PASS if any(p["enabled"] for p in peers) else WARNING,
                                 "at least one enabled peer", ">= 1", str(sum(p["enabled"] for p in peers))))
        exp = SettingsRepo(self.db).get(EXPORT_KEY)
        current = bool(exp) and exp.get("sha256") == self._fingerprint()
        checks.append(TestResult("export", PASS if current else WARNING, "exported server file matches NEXUS settings",
                                 "export is current", "current" if current else ("outdated" if exp else "never exported"),
                                 recommendation="" if current else "export again and apply it (wg syncconf)"))
        try:
            r = await self.run("wg", "--version", timeout=5, check=False)
            checks.append(TestResult("tools", PASS if r.returncode == 0 else FAIL, "wireguard-tools installed",
                                     "wg available", (r.stdout or r.stderr).strip()[:80]))
        except CommandNotFound:
            checks.append(TestResult("tools", FAIL, "wireguard-tools installed", "wg available", "not installed",
                                     recommendation="sudo apt install wireguard-tools"))
        live = await self._live_interface(s.interface)
        if live is None:
            checks.append(TestResult("interface", WARNING, f"interface {s.interface} active with these settings",
                                     s.address, "interface not present (not activated yet)"))
        else:
            same = s.address.split("/")[0] in live
            checks.append(TestResult("interface", PASS if same else FAIL,
                                     f"interface {s.interface} active with these settings", s.address,
                                     ", ".join(live) or "no address"))
        if s.lan_access:
            try:
                fwd = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
            except OSError:
                fwd = "unknown"
            checks.append(TestResult("ip_forward", PASS if fwd == "1" else FAIL, "IPv4 forwarding for LAN access",
                                     "net.ipv4.ip_forward = 1", f"= {fwd}",
                                     recommendation="" if fwd == "1" else "see the activation commands (administrator)"))
        return [c.as_dict() for c in checks]

    async def _live_interface(self, name: str) -> list[str] | None:
        try:
            r = await self.run("ip", "-j", "addr", "show", "dev", name, timeout=5, check=False)
            data = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        except (CommandNotFound, ValueError):
            return None
        data = [d for d in data if isinstance(d, dict) and d.get("ifname")]
        if not data:
            return None
        return [a["local"] for a in data[0].get("addr_info", []) if a.get("family") == "inet"]


def _slug(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:40].strip("-") or "wireguard"
