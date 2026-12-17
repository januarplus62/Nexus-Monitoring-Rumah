"""Firewall Management: root helper validation/protection, real nftables in a private namespace, NEXUS API."""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from firewall import fw_daemon as fd
from tests.conftest import login

ROOT = Path(__file__).resolve().parent.parent


def _userns_ok() -> bool:
    if not shutil.which("unshare") or not shutil.which("nft"):
        return False
    r = subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True)
    return r.returncode == 0


needs_netns = pytest.mark.skipif(not _userns_ok(), reason="unprivileged user/network namespaces unavailable")


# ------------------------------------------------------------------ real kernel, private namespace
@needs_netns
def test_real_nftables_blocks_rolls_back_and_protects():
    r = subprocess.run(["unshare", "-rn", sys.executable, str(ROOT / "tests" / "fw_netns_scenario.py")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    o = json.loads(r.stdout.strip().splitlines()[-1])
    assert o["baseline_dev_to_srv"] and o["baseline_srv_to_dev"]
    # protected targets: refused, nothing applied
    assert not o["refuse_gateway"]["ok"] and "gateway" in o["refuse_gateway"]["refused"][0]["reason"]
    assert not o["refuse_cidr_with_server"]["ok"]
    assert not o["refuse_admin_ip"]["ok"] and "administrator" in o["refuse_admin_ip"]["refused"][0]["reason"]
    assert o["table_after_refusals"] is False
    # MAC block, direction in: device -> server dropped, server monitoring -> device still answered
    assert o["apply_mac_in"]["ok"] and o["mac_in_dev_to_srv"] is False and o["mac_in_srv_to_dev"] is True
    assert not o["second_apply_while_pending"]["ok"] and not o["wrong_token"]["ok"] and o["confirm"]["ok"]
    assert o["active_saved"][0]["target"] == "02:00:00:00:77:02"
    assert o["counters"]["nexus: device-initiated|input"] >= 1
    # isolation both ways, then automatic rollback to the confirmed rule when not confirmed
    assert o["apply_both"] and o["both_srv_to_dev"] is False and o["both_dev_to_srv"] is False
    assert o["pending_after_timeout"] is None
    assert o["after_rollback_dev_to_srv"] is False and o["after_rollback_srv_to_dev"] is True
    assert o["allow_overrides_nexus_block"] is True and o["manual_rollback"]["ok"]
    # boot: confirmed rules come back; a foreign table (UFW's place) is never touched
    assert o["restore"]["restored"] == 1 and o["restored_dev_to_srv"] is False
    assert "ufwlike" in o["tables"]


# ------------------------------------------------------------------ validation and protection (no kernel)
def test_rule_validation():
    ok = fd.parse_rules([{"action": "block", "target_type": "mac", "target": "AA-BB-CC-DD-EE-0F"},
                         {"action": "block", "target_type": "ip", "target": "192.168.1.50", "direction": "both",
                          "out_ips": ["192.168.1.50"]},
                         {"action": "allow", "target_type": "cidr", "target": "10.1.2.3/24"}])
    assert ok[0]["target"] == "aa:bb:cc:dd:ee:0f" and str(ok[2]["target"]) == "10.1.2.0/24"
    for bad in ({"action": "block", "target_type": "mac", "target": "ff:ff:ff:ff:ff:ff"},
                {"action": "block", "target_type": "mac", "target": "01:00:5e:00:00:01"},
                {"action": "block", "target_type": "ip", "target": "127.0.0.1"},
                {"action": "block", "target_type": "cidr", "target": "0.0.0.0/0"},
                {"action": "block", "target_type": "cidr", "target": "10.0.0.0/8"},
                {"action": "block", "target_type": "ip", "target": "1.2.3.4; flush ruleset"},
                {"action": "drop", "target_type": "ip", "target": "1.2.3.4"},
                {"action": "block", "target_type": "ip", "target": "1.2.3.4", "direction": "forward"}):
        with pytest.raises(fd.Refused):
            fd.parse_rules([bad])
    with pytest.raises(fd.Refused):
        fd.parse_rules([{"action": "block", "target_type": "ip", "target": "10.0.0.1"}] * (fd.MAX_RULES + 1))


def test_render_uses_only_validated_values():
    text = fd.render(fd.parse_rules([{"action": "block", "target_type": "mac", "target": "aa:bb:cc:dd:ee:01"},
                                     {"action": "block", "target_type": "ip", "target": "192.168.1.9", "direction": "both"},
                                     {"action": "allow", "target_type": "ip", "target": "fd00::5"}]))
    assert f"table inet {fd.TABLE}" in text and "flush ruleset" not in text
    assert "set in_mac { type ether_addr; elements = { aa:bb:cc:dd:ee:01 } }" in text
    assert "elements = { 192.168.1.9/32 }" in text and "fd00::5/128" in text
    assert fd.replace_script(None) == f"table inet {fd.TABLE}\ndelete table inet {fd.TABLE}\n"


class FakeHost(fd.Host):
    def __init__(self):
        self.text = None
        self.applied = []

    def own(self):
        return {"192.168.1.38", "fe80::1"}, {"00:11:22:33:44:55"}

    def gateways(self):
        return {"192.168.1.1"}

    def neighbours(self):
        return {"192.168.1.1": "10:20:30:40:50:60", "192.168.1.77": "aa:aa:aa:aa:aa:77"}

    def ssh_peers(self):
        return {"192.168.1.77"}

    def apply_text(self, text):
        self.applied.append(text)
        tail = text.split("\n", 2)[2]
        self.text = tail or None

    def table_text(self):
        return self.text

    def table_json(self):
        return [{"table": {}}] if self.text else []

    def version(self):
        return "nftables vTEST"

    def ufw_active(self):
        return True


def test_protection_covers_server_gateway_ssh_and_admin():
    prot = fd.protected_set(FakeHost(), ["192.168.1.66"])
    cases = [("mac", "00:11:22:33:44:55", "MAC server"), ("mac", "10:20:30:40:50:60", "gateway"),
             ("ip", "192.168.1.1", "gateway"), ("ip", "192.168.1.38", "server"), ("ip", "192.168.1.77", "SSH"),
             ("mac", "aa:aa:aa:aa:aa:77", "SSH"), ("ip", "192.168.1.66", "administrator"),
             ("cidr", "192.168.0.0/16", "")]
    for kind, target, why in cases:
        refused = fd.check_protected(fd.parse_rules([{"action": "block", "target_type": kind, "target": target}]), prot)
        assert refused and why in " ".join(x["reason"] for x in refused), (kind, target, refused)
    fine = fd.parse_rules([{"action": "block", "target_type": "ip", "target": "192.168.1.50"},
                           {"action": "allow", "target_type": "ip", "target": "192.168.1.1"}])
    assert fd.check_protected(fine, prot) == []
    hidden = fd.parse_rules([{"action": "block", "target_type": "mac", "target": "aa:bb:cc:00:00:01", "direction": "both",
                              "out_ips": ["192.168.1.38"]}])
    assert fd.check_protected(hidden, prot)                          # protected address smuggled in out_ips


def test_proc_net_parsing():
    assert fd._proc_addr("0101A8C0", False) == "192.168.1.1"
    assert fd._proc_addr("0000000000000000FFFF00000101A8C0", True) == "192.168.1.1"


# ------------------------------------------------------------------ daemon over a real unix socket + NEXUS API
class DaemonThread:
    def __init__(self, path: Path, state: Path, uids: set[int]):
        self.path, self.host = path, FakeHost()
        self.daemon = fd.FirewallDaemon(self.host, state, uids)
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def main():
            self.server = await asyncio.start_unix_server(self.daemon.serve_client, path=str(self.path))
            self.ready.set()
            await self.server.serve_forever()
        try:
            self.loop.run_until_complete(main())
        except (asyncio.CancelledError, RuntimeError):
            pass

    def __enter__(self):
        self.thread.start()
        assert self.ready.wait(5)
        return self

    def __exit__(self, *a):
        self.loop.call_soon_threadsafe(self.server.close)
        for t in asyncio.all_tasks(self.loop):
            self.loop.call_soon_threadsafe(t.cancel)
        self.thread.join(3)


def _fw_app(settings, sock):
    import dataclasses
    from app import create_app
    s = dataclasses.replace(settings, extra={**settings.extra, "firewall": {"socket": str(sock), "confirm_timeout": 15}})
    app = create_app(s)
    app.state.scanner._scan = lambda: asyncio.sleep(0, {"observed": 0})
    return app


def test_peer_credentials_are_checked(tmp_path):
    sock = tmp_path / "fw.sock"
    with DaemonThread(sock, tmp_path / "state", {os.getuid() + 12345}):
        from firewall.firewall_manager import HelperClient
        res = asyncio.run(HelperClient(str(sock)).request({"op": "status"}))
        assert res == {"ok": False, "error": "not allowed"}


def test_firewall_api_end_to_end(settings, tmp_path):
    sock = tmp_path / "fw.sock"
    with DaemonThread(sock, tmp_path / "state", {os.getuid()}) as d:
        app = _fw_app(settings, sock)
        with TestClient(app) as client:
            login(client, app)
            st = client.get("/api/firewall/status").json()
            assert st["available"] and st["ufw_active"] is True and st["table"] is False
            assert "192.168.1.1" in st["protected"]["ips"]
            db = app.state.engine.db
            now = time.time()
            db.execute("INSERT INTO devices(mac, ip, hostname, first_seen, last_seen, updated_at)"
                       " VALUES (?,?,?,?,?,?)", ("aa:bb:cc:dd:ee:01", "192.168.1.50", "hp-tamu", now, now, now))
            client.post("/api/cameras", json={"name": "GERBANG", "ip": "192.168.1.23"})

            assert client.post("/api/firewall/rules", json={"target_type": "mac", "target": "zz"}).status_code == 400
            assert client.post("/api/firewall/rules", json={"target_type": "cidr", "target": "10.0.0.0/8"}).status_code == 400
            r = client.post("/api/firewall/rules", json={"target_type": "mac", "target": "AA:BB:CC:DD:EE:01"})
            assert r.status_code == 201 and r.json()["name"] == "hp-tamu" and r.json()["applied"] is False
            mac_rule = r.json()["id"]
            assert client.post("/api/firewall/rules", json={"target_type": "mac", "target": "aa:bb:cc:dd:ee:01"}).status_code == 409
            cam = client.post("/api/firewall/rules", json={"target_type": "ip", "target": "192.168.1.23", "direction": "both"}).json()
            rules = client.get("/api/firewall/rules").json()
            assert len(rules["rules"]) == 2
            assert rules["warnings"][0]["cameras"] == ["GERBANG"] and "terputus" in rules["warnings"][0]["effect"]
            assert d.host.applied == []                                  # drafts never reach the kernel

            # a rule that targets the gateway is refused as a whole, before anything is applied
            gw = client.post("/api/firewall/rules", json={"target_type": "ip", "target": "192.168.1.1"}).json()
            chk = client.post("/api/firewall/check").json()
            assert chk["ok"] is False and "gateway" in chk["refused"][0]["reason"]
            r = client.post("/api/firewall/apply")
            assert r.status_code == 422 and r.json()["detail"]["refused"] and d.host.applied == []
            assert client.delete(f"/api/firewall/rules/{gw['id']}").status_code == 200
            client.patch(f"/api/firewall/rules/{cam['id']}", json={"enabled": False})

            r = client.post("/api/firewall/apply")
            assert r.status_code == 200 and r.json()["applied"] == 1 and r.json()["timeout"] == 15
            assert "aa:bb:cc:dd:ee:01" in d.host.text and "192.168.1.23" not in d.host.text
            assert client.post("/api/firewall/apply").status_code == 409       # one change at a time
            assert client.get("/api/firewall/status").json()["pending"]["rule_ids"] == [mac_rule]
            assert client.post("/api/firewall/confirm").json() == {"confirmed": 1}
            assert client.post("/api/firewall/confirm").status_code == 409
            listed = {x["id"]: x for x in client.get("/api/firewall/rules").json()["rules"]}
            assert listed[mac_rule]["applied"] is True and listed[cam["id"]]["applied"] is False
            assert client.get("/api/firewall/status").json()["active_rule_ids"] == [mac_rule]
            assert db.query_one("SELECT is_blocked FROM devices WHERE mac = ?", ("aa:bb:cc:dd:ee:01",))["is_blocked"] == 1

            # second change, then the administrator rolls it back
            client.patch(f"/api/firewall/rules/{cam['id']}", json={"enabled": True})
            client.post("/api/firewall/apply")
            assert "192.168.1.23" in d.host.text
            assert client.post("/api/firewall/rollback").json() == {"rolled_back": True}
            assert "192.168.1.23" not in d.host.text and "aa:bb:cc:dd:ee:01" in d.host.text

            hist = client.get("/api/firewall/history").json()
            actions = [h["action"] for h in hist]
            for a in ("firewall.rule_create", "firewall.apply", "firewall.confirm", "firewall.rollback", "firewall.rule_delete"):
                assert a in actions
            assert any(h["action"] == "firewall.apply" and not h["success"] for h in hist)   # refused apply recorded

            viewer = TestClient(app)
            login(viewer, app, username="viewer1", role="viewer")
            assert viewer.get("/api/firewall/rules").status_code == 200
            assert viewer.post("/api/firewall/rules", json={"target_type": "ip", "target": "192.168.1.9"}).status_code == 403
            assert viewer.post("/api/firewall/apply").status_code == 403
            assert TestClient(app).get("/api/firewall/status").status_code == 401


def test_unconfirmed_change_rolls_back_through_the_api(settings, tmp_path):
    sock = tmp_path / "fw.sock"
    with DaemonThread(sock, tmp_path / "state", {os.getuid()}) as d:
        app = _fw_app(settings, sock)
        with TestClient(app) as client:
            login(client, app)
            client.post("/api/firewall/rules", json={"target_type": "ip", "target": "192.168.1.60"})
            assert client.post("/api/firewall/apply").status_code == 200
            assert "192.168.1.60" in d.host.text
            # the helper's own timer (here shortened) undoes the change; NEXUS cannot confirm it any more
            token = d.daemon.pending["token"]
            d.daemon._timer.cancel()
            asyncio.run_coroutine_threadsafe(d.daemon._expire(token, 0.2), d.loop).result(5)
            assert d.host.text is None and d.daemon.pending is None
            r = client.post("/api/firewall/confirm")
            assert r.status_code == 409


def test_firewall_without_helper_is_reported(settings, tmp_path):
    app = _fw_app(settings, tmp_path / "missing.sock")
    with TestClient(app) as client:
        login(client, app)
        st = client.get("/api/firewall/status").json()
        assert st["installed"] is False and st["available"] is False and "not installed" in st["error"]
        client.post("/api/firewall/rules", json={"target_type": "ip", "target": "192.168.1.61"})
        assert client.post("/api/firewall/apply").status_code == 503


# ------------------------------------------------------------------ regressions (scan fixes)
class BrokenRestoreHost(FakeHost):
    """The previous ruleset cannot be loaded again (e.g. nft rejects its own listing)."""

    def apply_text(self, text):
        if "BROKEN" in text:
            raise fd.Refused("nft rejected the ruleset: test")
        super().apply_text(text)


def test_failed_rollback_removes_table_and_unblocks_later_changes(tmp_path):
    host = BrokenRestoreHost()
    host.text = "table inet nexus_fw { BROKEN }\n"
    d = fd.FirewallDaemon(host, tmp_path / "state", {0})
    rules = [{"action": "block", "target_type": "ip", "target": "192.168.1.50"}]

    async def scenario():
        first = await d.handle({"op": "apply", "rules": rules, "timeout": 15})
        assert first["ok"]
        res = await d.handle({"op": "rollback"})
        assert res["ok"] is False and "removed" in res["error"]
        assert d.pending is None and host.text is None               # fail open: no NEXUS table left
        again = await d.handle({"op": "apply", "rules": rules, "timeout": 15})
        assert again["ok"], again                                     # not stuck "waiting for confirmation"
        await d.handle({"op": "rollback"})
    asyncio.run(scenario())


def test_invalid_timeout_gets_a_clear_error(tmp_path):
    d = fd.FirewallDaemon(FakeHost(), tmp_path / "state", {0})
    res = asyncio.run(d.handle({"op": "apply", "timeout": "abc",
                                "rules": [{"action": "block", "target_type": "ip", "target": "192.168.1.50"}]}))
    assert res["ok"] is False and "timeout must be" in res["error"]


def test_oversized_request_is_answered(tmp_path):
    sock = tmp_path / "fw.sock"
    d = fd.FirewallDaemon(FakeHost(), tmp_path / "state", {os.getuid()})

    async def scenario():
        server = await asyncio.start_unix_server(d.serve_client, path=str(sock), limit=1024)
        async with server:
            reader, writer = await asyncio.open_unix_connection(str(sock))
            writer.write(json.dumps({"op": "status", "pad": "x" * 4000}).encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), 5)
            writer.close()
            return json.loads(line)
    assert asyncio.run(scenario()) == {"ok": False, "error": "request too large"}


def test_allow_user_option_replaces_the_default():
    assert fd.parse_args([]).allow_user == ["nexus"]
    assert fd.parse_args(["--allow-user", "svc"]).allow_user == ["svc"]


def test_firewall_unit_template_is_rendered_for_the_service_user():
    unit = (ROOT / "scripts" / "systemd" / "nexus-fw.service.in").read_text()
    assert "--allow-user @USER@ --group @GROUP@" in unit and "file://@INSTALL_DIR@/" in unit
    script = (ROOT / "scripts" / "install-firewall-helper.sh").read_text()
    assert "nexus-fw.service.in" in script and "--user" in script
    r = subprocess.run(["bash", "-n", str(ROOT / "scripts" / "install-firewall-helper.sh")], capture_output=True)
    assert r.returncode == 0, r.stderr
