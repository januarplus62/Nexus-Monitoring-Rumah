"""Runs inside `unshare -rn` (a private user + network namespace, nothing on the host changes).

Builds a two-machine network with a veth pair: "server" 10.77.0.1 (this namespace, gateway 10.77.0.254 behind it)
and "device" 10.77.0.2 with a fixed MAC in a nested namespace, then drives the real FirewallDaemon with the real nft
binary and real pings. Prints one JSON object with the observations; tests/test_firewall.py asserts on them.
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from firewall import fw_daemon as fd  # noqa: E402

DEV_MAC = "02:00:00:00:77:02"


def sh(*cmd, check=True):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=check, timeout=20)


def ping(ns_pid, target):
    cmd = ["ping", "-c", "1", "-W", "1", target]
    if ns_pid:
        cmd = ["nsenter", "-t", str(ns_pid), "-n", *cmd]
    return subprocess.run(cmd, capture_output=True, timeout=10).returncode == 0


async def main():
    out = {}
    sh("ip", "link", "set", "lo", "up")
    dev = subprocess.Popen(["unshare", "-n", "sleep", "60"])
    time.sleep(0.3)
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", str(dev.pid))
    sh("ip", "addr", "add", "10.77.0.1/24", "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    sh("ip", "route", "add", "default", "via", "10.77.0.254")
    n = ["nsenter", "-t", str(dev.pid), "-n"]
    sh(*n, "ip", "link", "set", "lo", "up")
    sh(*n, "ip", "link", "set", "veth1", "address", DEV_MAC)
    sh(*n, "ip", "addr", "add", "10.77.0.2/24", "dev", "veth1")
    sh(*n, "ip", "link", "set", "veth1", "up")
    time.sleep(0.5)
    out["baseline_dev_to_srv"] = ping(dev.pid, "10.77.0.1")
    out["baseline_srv_to_dev"] = ping(None, "10.77.0.2")

    # a foreign table (stands in for UFW's): must survive every NEXUS change and rollback
    subprocess.run(["nft", "-f", "-"], input="table ip ufwlike {\n chain c {\n  type filter hook input priority 0; policy accept;\n  counter\n }\n}\n",
                   text=True, check=True)
    state = Path(tempfile.mkdtemp())
    d = fd.FirewallDaemon(fd.Host(), state, {os.getuid()})

    # protected targets are refused, nothing applied
    r = await d.handle({"op": "apply", "rules": [{"action": "block", "target_type": "ip", "target": "10.77.0.254"}]})
    out["refuse_gateway"] = r
    r = await d.handle({"op": "apply", "rules": [{"action": "block", "target_type": "cidr", "target": "10.77.0.0/24"}]})
    out["refuse_cidr_with_server"] = r
    r = await d.handle({"op": "apply", "rules": [{"action": "block", "target_type": "ip", "target": "10.77.0.2"}],
                        "protect_ips": ["10.77.0.2"]})
    out["refuse_admin_ip"] = r
    out["table_after_refusals"] = d.host.table_text() is not None

    # block by MAC, direction in: device cannot reach the server, server monitoring still gets replies
    r = await d.handle({"op": "apply", "rules": [{"id": 1, "action": "block", "target_type": "mac", "target": DEV_MAC}],
                        "timeout": 15})
    out["apply_mac_in"] = {k: v for k, v in r.items() if k != "token"}
    out["mac_in_dev_to_srv"] = ping(dev.pid, "10.77.0.1")
    out["mac_in_srv_to_dev"] = ping(None, "10.77.0.2")
    out["second_apply_while_pending"] = await d.handle({"op": "apply", "rules": []})
    out["wrong_token"] = await d.handle({"op": "confirm", "token": "nope"})
    out["confirm"] = await d.handle({"op": "confirm", "token": r["token"]})
    out["active_saved"] = json.loads((state / "active.json").read_text())["rules"]
    st = await d.handle({"op": "status"})
    out["counters"] = st["counters"]

    # isolate (both) by IP: server cannot reach the device either; not confirmed -> automatic rollback
    r = await d.handle({"op": "apply", "rules": [{"id": 2, "action": "block", "target_type": "ip", "target": "10.77.0.2",
                                                    "direction": "both"}], "timeout": 15})
    out["apply_both"] = r["ok"]
    out["both_srv_to_dev"] = ping(None, "10.77.0.2")
    out["both_dev_to_srv"] = ping(dev.pid, "10.77.0.1")
    d.pending["deadline"] = time.time()
    d._timer.cancel()
    asyncio.create_task(d._expire(d.pending["token"], 0.5))
    await asyncio.sleep(1.5)
    out["pending_after_timeout"] = d.pending
    # back to the confirmed MAC rule
    out["after_rollback_dev_to_srv"] = ping(dev.pid, "10.77.0.1")
    out["after_rollback_srv_to_dev"] = ping(None, "10.77.0.2")

    # allow exception inside a blocked network
    r = await d.handle({"op": "apply", "rules": [
        {"action": "block", "target_type": "cidr", "target": "10.88.0.0/16"},
        {"action": "allow", "target_type": "mac", "target": DEV_MAC}], "timeout": 15})
    out["allow_overrides_nexus_block"] = ping(dev.pid, "10.77.0.1")
    out["manual_rollback"] = await d.handle({"op": "rollback"})

    # restart = restore the confirmed rules (boot)
    sh("nft", "delete", "table", "inet", fd.TABLE)
    d2 = fd.FirewallDaemon(fd.Host(), state, {os.getuid()})
    out["restore"] = await d2.restore()
    out["restored_dev_to_srv"] = ping(dev.pid, "10.77.0.1")
    out["tables"] = sh("nft", "list", "tables").stdout.split()
    dev.kill()
    print(json.dumps(out, default=str))


asyncio.run(main())
