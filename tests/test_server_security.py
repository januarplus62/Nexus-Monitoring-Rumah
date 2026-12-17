"""Server Security monitoring: parsers, the read-only root helper, the monitor, notifications (e-mail, local-only
alerts) and the API. Nothing here touches the real system: the helper is exercised with fake commands and a unix
socket in tmp_path; the monitor with a fake helper, fake local source and a fake clock."""
import asyncio
import json
import os
import pwd
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from database.database import Database
from firewall.firewall_manager import HelperUnavailable
from notifications import channels as ch
from notifications.notification_manager import (
    NotificationError,
    NotificationManager,
    validate_settings,
)
from notifications.rules import Alert
from security.encryption import Cipher
from security.secrets import SecretStore
from server_security import nexus_sec
from server_security import parsers as P
from server_security.monitor import (
    ServerSecurityError,
    ServerSecurityMonitor,
    hardening_checklist,
)
from server_security.monitor import validate_settings as validate_sec_settings
from tests.conftest import login
from tests.test_security import _app as _security_app

T0 = 1_800_000_000.0


# ============================================================================ parsers
SS_TEXT = """\
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))
tcp LISTEN 0 4096 [::]:22 [::]:* users:(("sshd",pid=900,fd=4))
tcp LISTEN 0 128 127.0.0.1:8000 0.0.0.0:* users:(("uvicorn",pid=1200,fd=7))
udp UNCONN 0 0 0.0.0.0:51234 0.0.0.0:* users:(("python3",pid=50,fd=9))
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*
udp ESTAB 0 0 192.168.1.5%enp2s0:68 192.168.1.1:67
tcp ESTAB 0 0 192.168.1.5:22 192.168.1.77:50122 users:(("sshd",pid=3000,fd=4))
tcp ESTAB 0 0 192.168.1.5:41000 93.184.216.34:443 users:(("curl",pid=3100,fd=5))
tcp ESTAB 0 0 [2001:db8::5]:41001 [2606:4700::1]:4444
tcp TIME-WAIT 0 0 192.168.1.5:41002 93.184.216.34:443
"""


def test_parse_ss_listening_and_connections():
    socks = P.parse_ss(SS_TEXT)
    assert len(socks) == 10
    lis = P.listening(socks)
    assert {(s["proto"], s["local_ip"], s["local_port"]) for s in lis} == {
        ("tcp", "0.0.0.0", 22), ("tcp", "::", 22), ("tcp", "127.0.0.1", 8000), ("udp", "0.0.0.0", 51234),
        ("udp", "0.0.0.0", 5353)}
    assert next(s for s in lis if s["local_port"] == 8000)["process"] == "uvicorn"
    conns = P.connections(socks)
    peers = {(c["peer_ip"], c["peer_port"]) for c in conns}
    assert ("192.168.1.77", 50122) in peers and ("93.184.216.34", 443) in peers and ("2606:4700::1", 4444) in peers
    assert ("192.168.1.1", 67) in peers                 # interface suffix stripped
    assert all(c["state"] != "TIME-WAIT" for c in conns)


def test_split_addr_forms():
    assert P.split_addr("[fe80::1]%eth0:546") == ("fe80::1", 546)
    assert P.split_addr("*:22") == ("*", 22)
    assert P.split_addr("[::ffff:10.0.0.1]:80") == ("10.0.0.1", 80)
    assert P.split_addr("garbage") == (None, None)


SSH_LINES = [
    ("Accepted publickey for alice from 192.168.1.77 port 50122 ssh2: ED25519 SHA256:abcDEF123", "success"),
    ("Accepted password for bob from 10.0.0.9 port 4000 ssh2", "success"),
    ("Failed password for invalid user admin from 203.0.113.5 port 3333 ssh2", "failed"),
    ("Failed password for root from 203.0.113.5 port 3334 ssh2", "failed"),
    ("Invalid user oracle from 203.0.113.6 port 1111", "invalid_user"),
    ("User root from 127.0.0.1 not allowed because not listed in AllowUsers", "not_allowed"),
    ("Connection closed by invalid user test 203.0.113.6 port 1111 [preauth]", "preauth_closed"),
    ("Disconnected from authenticating user root 203.0.113.7 port 2222 [preauth]", None),
    ("error: maximum authentication attempts exceeded for root from 203.0.113.8 port 9 ssh2 [preauth]", "max_auth"),
    ("Unable to negotiate with 198.51.100.4 port 5555: no matching key exchange method found.", "probe"),
    ("Connection from 192.168.1.77 port 50122 on 192.168.1.5 port 22 rdomain \"\"", "connection"),
    ("pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)", None),
    ("Accepted publickey for evil from not-an-ip port 1 ssh2", None),
]


@pytest.mark.parametrize("msg,kind", SSH_LINES)
def test_parse_ssh(msg, kind):
    ev = P.parse_ssh(msg, T0)
    assert (ev["kind"] if ev else None) == kind


def test_parse_ssh_fields():
    ev = P.parse_ssh(SSH_LINES[0][0], T0)
    assert ev["username"] == "alice" and ev["ip"] == "192.168.1.77" and ev["method"] == "publickey"
    assert ev["key_type"] == "ED25519" and ev["fingerprint"] == "SHA256:abcDEF123"
    inv = P.parse_ssh(SSH_LINES[2][0], T0)
    assert inv["invalid_user"] and inv["username"] == "admin"


def test_failure_attempts_count_connections_not_lines():
    lines = ["Invalid user oracle from 203.0.113.6 port 1111",
             "Failed password for invalid user oracle from 203.0.113.6 port 1111 ssh2",
             "Connection closed by invalid user oracle 203.0.113.6 port 1111 [preauth]",
             "Failed password for root from 203.0.113.6 port 1112 ssh2",
             "Accepted publickey for alice from 203.0.113.6 port 1113 ssh2"]
    evs = [P.parse_ssh(m, T0 + i) for i, m in enumerate(lines)]
    a = P.failure_attempts(evs)["203.0.113.6"]
    assert a["count"] == 2 and a["root"] and a["invalid"] and a["users"] == {"oracle", "root"}


def _blk(src, dst, dpt, ts, proto="TCP"):
    return P.parse_ufw_block(f"[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC={src} DST={dst} LEN=60 TTL=50 PROTO={proto} "
                             f"SPT=40000 DPT={dpt} WINDOW=1024", ts)


def test_ufw_block_and_port_scan_detection():
    b = _blk("203.0.113.9", "192.168.1.5", 22, T0)
    assert b == {"ts": T0, "in": "eth0", "src": "203.0.113.9", "dst": "192.168.1.5", "proto": "tcp", "spt": 40000, "dpt": 22}
    assert P.parse_ufw_block("[UFW ALLOW] SRC=1.2.3.4 DST=5.6.7.8", T0) is None
    scan = [_blk("203.0.113.9", "192.168.1.5", 1000 + i, T0 + i) for i in range(12)]
    slow = [_blk("203.0.113.10", "192.168.1.5", 2000 + i, T0 + i * 120) for i in range(12)]   # 1 port / 2 min
    multicast = [_blk("192.168.1.20", "239.255.255.250", 3000 + i, T0 + i) for i in range(20)]
    broadcast = [_blk("192.168.1.21", "192.168.1.255", 4000 + i, T0 + i) for i in range(20)]
    res = P.port_scans(scan + slow + multicast + broadcast, set(), min_ports=10, window_s=60)
    assert [r["ip"] for r in res] == ["203.0.113.9"] and res[0]["ports"] == 12
    assert P.port_scans(scan, set(), 10, 60, P.parse_networks(["203.0.113.0/24"])) == []


UFW_VERBOSE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip
"""
UFW_NUMBERED = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    192.168.1.0/24
[ 2] 8000                       DENY IN     Anywhere
[ 3] 8080:8090/tcp              ALLOW IN    Anywhere
[ 4] 22/tcp (v6)                LIMIT IN    Anywhere (v6)
"""


def test_ufw_status_and_allow_check():
    u = P.parse_ufw_status(UFW_VERBOSE, UFW_NUMBERED)
    assert u["active"] is True and u["default"].startswith("deny (incoming)") and len(u["rules"]) == 4
    assert u["rules"][3]["v6"] and u["rules"][1]["action"] == "DENY"
    assert P.ufw_allows(u["rules"], 22, "tcp") is True
    assert P.ufw_allows(u["rules"], 8000, "tcp") is False
    assert P.ufw_allows(u["rules"], 8085, "tcp") is True and P.ufw_allows(u["rules"], 8085, "udp") is None
    assert P.parse_ufw_status("Status: inactive\n")["active"] is False


def test_fail2ban_parsers():
    line = "2026-12-17 09:30:01,123 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 203.0.113.5"
    assert P.parse_fail2ban_line(line)["action"] == "ban" and P.parse_fail2ban_line(line)["jail"] == "sshd"
    assert P.parse_fail2ban_line(line.replace("Ban", "Unban"))["action"] == "unban"
    assert P.parse_fail2ban_line(line.replace("203.0.113.5", "evil")) is None
    jail = """Status for the jail: sshd
|- Filter
|  |- Currently failed: 1
|  |- Total failed:     9
`- Actions
   |- Currently banned: 2
   |- Total banned:     4
   `- Banned IP list:   203.0.113.5 2001:db8::7 bogus"""
    j = P.parse_fail2ban_jail(jail)
    assert j == {"currently_failed": 1, "total_failed": 9, "currently_banned": 2, "total_banned": 4,
                 "banned": ["203.0.113.5", "2001:db8::7"]}
    assert P.parse_ignoreip("These IP addresses/networks are ignored:\n|- 127.0.0.1/8\n`- ::1") == ["127.0.0.1/8", "::1"]


def test_identity_and_audit_parsers():
    users = P.parse_passwd("root:x:0:0:root:/root:/bin/bash\nnexus:x:993:970::/var/lib/nexus:/usr/sbin/nologin\nbad\n")
    assert users["root"]["uid"] == 0 and not P.login_shell(users["nexus"]["shell"]) and "bad" not in users
    assert P.parse_group_members("sudo:x:27:alice,bob\nusers:x:100:\n") == {"sudo": ["alice", "bob"]}
    rows = P.parse_ausearch_csv("NODE,EVENT,ACTION,OBJ_PRIMARY\nh,SYSCALL,opened-file,/etc/passwd\n")
    assert rows == [{"node": "h", "event": "SYSCALL", "action": "opened-file", "obj_primary": "/etc/passwd"}]
    assert P.parse_ausearch_csv({"error": "x"}) == []


# ============================================================================ root helper (read-only)
def test_helper_rejects_unknown_ops_and_bad_values():
    assert nexus_sec.handle({"op": "ufw_allow"}) == {"ok": False, "error": "unknown op 'ufw_allow'"}
    assert "cursor" in nexus_sec.handle({"op": "ssh_journal", "cursor": "s=1; rm -rf /"})["error"]
    assert "limit" in nexus_sec.handle({"op": "ssh_journal", "limit": 10 ** 9})["error"]
    assert "since" in nexus_sec.handle({"op": "fail2ban_log", "since": "yesterday"})["error"]
    # every operation is a fixed name; none of them changes the system
    assert set(nexus_sec.OPS) == {"status", "ports", "ssh_journal", "ufw_blocks", "sudo_journal", "ufw", "fail2ban",
                                  "fail2ban_log", "sshd", "files", "audit", "aide"}


def test_helper_commands_are_constant_argv(monkeypatch):
    calls = []

    class Proc:
        def __init__(self, argv, **kw):
            calls.append(argv)
            self.stdout = iter([json.dumps({"__CURSOR": "s=abc;i=1", "__REALTIME_TIMESTAMP": "1800000000000000",
                                            "MESSAGE": "Accepted publickey for a from 1.2.3.4 port 1 ssh2"}).encode() + b"\n"])
            self.returncode = 0

        def poll(self):
            return 0

        def kill(self):
            pass

        def communicate(self, timeout=None):
            return b"", b""
    monkeypatch.setattr(nexus_sec.subprocess, "Popen", Proc)
    monkeypatch.setattr(nexus_sec.shutil, "which", lambda *a, **k: "/usr/bin/x")
    res = nexus_sec.handle({"op": "ssh_journal", "cursor": "s=abc;i=0", "limit": 10})
    assert res["ok"] and res["cursor"] == "s=abc;i=1" and res["entries"][0]["ts"] == 1_800_000_000.0
    argv = calls[0]
    assert isinstance(argv, list) and argv[0] == "journalctl"
    assert argv[argv.index("--after-cursor") + 1] == "s=abc;i=0"          # passed as one argv item, no shell


def test_sudo_entries_never_keep_arguments():
    e = nexus_sec.sudo_entry("alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/mysql -uroot -pS3cret")
    assert e == {"kind": "command", "user": "alice", "runas": "root", "tty": "pts/0", "command": "mysql"}
    assert "S3cret" not in json.dumps(e)
    assert nexus_sec.sudo_entry("bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh")["kind"] == "not_in_sudoers"
    f = nexus_sec.sudo_entry("pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/8 ruser=bob rhost=  user=bob")
    assert f["kind"] == "auth_failure" and f["user"] == "bob"


def test_files_op_returns_hashes_not_content(tmp_path, monkeypatch):
    secret = tmp_path / "shadow"
    secret.write_text("root:$6$SUPERSECRETHASH:19000:0:99999:7:::\n")
    monkeypatch.setattr(nexus_sec, "WATCHED_FILES", (str(secret), str(tmp_path / "missing"), str(tmp_path / "*.conf")))
    (tmp_path / "a.conf").write_text("x")
    res = nexus_sec.handle({"op": "files"})
    assert res["ok"] and "SUPERSECRETHASH" not in json.dumps(res)
    info = res["files"][str(secret)]
    assert len(info["sha256"]) == 64 and info["mode"].startswith("-")
    assert res["files"][str(tmp_path / "missing")] == {"missing": True}
    assert str(tmp_path / "a.conf") in res["files"]


def test_fail2ban_log_since_filter(tmp_path, monkeypatch):
    log = tmp_path / "fail2ban.log"
    log.write_text("2026-12-17 09:00:00,1 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.1\n"
                   "2026-12-17 10:00:00,1 fail2ban.filter  [1]: INFO    [sshd] Found 203.0.113.2\n"
                   "2026-12-17 10:00:01,1 fail2ban.server  [1]: INFO    Starting Fail2ban\n")
    monkeypatch.setattr(nexus_sec, "FAIL2BAN_LOGS", (str(log), str(tmp_path / "none.1")))
    since = int(time.mktime(time.strptime("2026-12-17 09:30:00", "%Y-%m-%d %H:%M:%S")))
    res = nexus_sec.handle({"op": "fail2ban_log", "since": since})
    assert len(res["lines"]) == 1 and "Found 203.0.113.2" in res["lines"][0]


def _serve(sock_path, allow_users):
    args = nexus_sec.parse_args(["--socket", str(sock_path), "--group", ""] +
                                [x for u in allow_users for x in ("--allow-user", u)])
    loop = asyncio.new_event_loop()
    task = loop.create_task(nexus_sec.main_async(args))
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    for _ in range(100):
        if sock_path.exists():
            break
        time.sleep(0.02)
    return loop, task


def _ask(sock_path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(str(sock_path))
        s.sendall(json.dumps(payload).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf)


@pytest.mark.parametrize("allowed", [True, False])
def test_helper_socket_peer_check(tmp_path, allowed):
    me = pwd.getpwuid(os.getuid()).pw_name
    sock = tmp_path / "run" / "sec.sock"
    loop, task = _serve(sock, [me] if allowed else ["no-such-user-xyz"])
    try:
        assert oct(sock.stat().st_mode & 0o777) == "0o660"
        res = _ask(sock, {"op": "status"})
        if allowed or os.getuid() == 0:
            assert res["ok"] and res["version"] == nexus_sec.VERSION
        else:
            assert res == {"ok": False, "error": "not allowed"}
        if allowed:
            assert _ask(sock, ["not", "an", "object"]) == {"ok": False, "error": "bad request"}
            assert _ask(sock, {"op": "ufw_reset"}) == {"ok": False, "error": "unknown op 'ufw_reset'"}
    finally:
        loop.call_soon_threadsafe(task.cancel)
        loop.call_soon_threadsafe(loop.stop)


# ============================================================================ monitor
class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


class FakeHelper:
    """Answers like nexus-sec; tests fill `answers` (op -> dict or callable(payload) -> dict)."""

    def __init__(self):
        self.answers = {}
        self.calls = []
        self.down = False

    async def request(self, payload):
        self.calls.append(payload)
        if self.down:
            raise HelperUnavailable("security helper (nexus-sec.service) is not installed or not running")
        a = self.answers.get(payload["op"], {"ok": False, "error": "not available in test"})
        return a(payload) if callable(a) else a


class FakeLocal:
    def __init__(self):
        self.ss = ""
        self.texts = {"/etc/passwd": "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
                      "/etc/group": "sudo:x:27:alice\n"}
        self.file_info = {}

    async def ports(self):
        return self.ss

    def files(self):
        return self.file_info

    def read_text(self, path, limit=0):
        return self.texts.get(path)


class FakeProc:
    def __init__(self):
        self.rows = []

    def sample(self, now):
        return self.rows


def _mon(tmp_path, status=None):
    db = Database(tmp_path / "s.db")
    db.migrate()
    helper, local, alerts, clock = FakeHelper(), FakeLocal(), [], Clock()

    async def notify(alert):
        alerts.append(alert)
    sp = tmp_path / "status.json"
    if status is not None:
        sp.write_text(json.dumps(status))
    m = ServerSecurityMonitor(db, helper, status_path=str(sp), notify=notify, local=local, proc=FakeProc(), clock=clock)
    return m, helper, local, alerts, clock, db


def run(coro):
    return asyncio.run(coro)


def _journal(lines, cursor):
    return lambda p: {"ok": True, "entries": [{"ts": T0 + i, "msg": m} for i, m in enumerate(lines)], "cursor": cursor,
                      "more": False}


def test_new_port_detection_after_baseline(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
    run(m.check_ports())
    assert alerts == [] and all(p["known"] for p in m.ports())             # first run = baseline
    assert not any(p["port"] == 51234 for p in m.ports())                  # ephemeral client UDP ignored
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT + 'tcp LISTEN 0 5 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=7,fd=3))\n'}
    clock.t += 30
    run(m.check_ports())
    assert [a.category for a in alerts] == ["security.ports"]
    assert "4444" in alerts[0].title and alerts[0].detail["process"] == "nc" and alerts[0].external
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
    clock.t += 30
    run(m.check_ports())
    assert next(p for p in m.ports() if p["port"] == 4444)["state"] == "CLOSED"
    assert len(alerts) == 1


def test_port_exposure_follows_ufw_rules(tmp_path):
    m, helper, *_ = _mon(tmp_path)
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
    helper.answers["ufw"] = {"ok": True, "verbose": UFW_VERBOSE, "numbered": UFW_NUMBERED}
    run(m.check_ports())
    run(m.check_ufw())
    states = {(p["proto"], p["address"], p["port"]): p["state"] for p in m.ports()}
    assert states[("tcp", "0.0.0.0", 22)] == "OPEN"
    assert states[("tcp", "127.0.0.1", 8000)] == "LOCAL"
    assert states[("udp", "0.0.0.0", 5353)] == "BLOCKED"


def test_ssh_bruteforce_root_and_new_ip_alerts(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    helper.answers["ssh_journal"] = _journal(["Accepted publickey for alice from 192.168.1.77 port 1 ssh2: ED25519 SHA256:x"], "c1")
    run(m.check_ssh())
    assert alerts == [] and m._cursors()["ssh"] == "c1"                     # history import: no alerts
    attack = [f"Failed password for invalid user u{i} from 203.0.113.5 port {1000 + i} ssh2" for i in range(5)]
    attack.append("Failed password for root from 203.0.113.5 port 2000 ssh2")
    attack.append("Accepted publickey for alice from 10.9.9.9 port 3 ssh2: ED25519 SHA256:y")
    attack.append("Accepted publickey for alice from 192.168.1.77 port 4 ssh2: ED25519 SHA256:x")
    helper.answers["ssh_journal"] = _journal(attack, "c2")
    seen = []
    helper_req = helper.request

    async def spy(p):
        seen.append(p)
        return await helper_req(p)
    helper.request = spy
    clock.t = T0 + 60
    run(m.check_ssh())
    assert seen[0]["cursor"] == "c1"
    kinds = [a.dedup_key.split(":")[0] for a in alerts]
    assert "ssh-root" in kinds and "ssh-new-ip" in kinds and "ssh-bf" in kinds and "ssh-login" in kinds
    bf = next(a for a in alerts if a.dedup_key == "ssh-bf:203.0.113.5")
    assert bf.severity == "critical" and bf.detail["attempts"] == 6 and bf.category == "security.ssh"
    new_ip = next(a for a in alerts if a.dedup_key.startswith("ssh-new-ip"))
    assert new_ip.detail["ip"] == "10.9.9.9"
    assert all(a.external for a in alerts)               # /opt/nexus-security is not running: NEXUS must send


def test_ssh_alerts_kept_local_when_nexus_security_already_sends_them(tmp_path):
    status = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(T0)), "last24h": {}, "services": {},
              "last_logins": []}
    m, helper, local, alerts, clock, db = _mon(tmp_path, status)
    run(m.check_status_json())
    assert m.status_json_fresh()
    helper.answers["ssh_journal"] = _journal([], "c1")
    run(m.check_ssh())
    helper.answers["ssh_journal"] = _journal([f"Failed password for root from 203.0.113.5 port {i} ssh2" for i in range(6)], "c2")
    run(m.check_ssh())
    assert alerts and all(not a.external for a in alerts)
    m.update_settings({"defer_covered_alerts": False})
    clock.t += 10
    helper.answers["ssh_journal"] = _journal(["Failed password for root from 203.0.113.9 port 1 ssh2"], "c3")
    run(m.check_ssh())
    assert alerts[-1].external


def test_port_scan_alert_from_ufw_blocks(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    msgs = [f"[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.5 PROTO=TCP SPT=1 DPT={p}" for p in range(20, 35)]
    helper.answers["ufw_blocks"] = lambda p: {"ok": True, "cursor": "k1", "entries": [{"ts": T0 - 30 + i, "msg": x} for i, x in enumerate(msgs)]}
    run(m.check_ufw_blocks())
    assert [a.dedup_key for a in alerts] == ["scan:203.0.113.9"] and alerts[0].category == "security.ports"
    sus = m.suspicious_ips()
    assert sus[0]["ip"] == "203.0.113.9" and sus[0]["scan"] and sus[0]["ports_probed"] == 15


def test_helper_missing_falls_back_to_local_and_status_json(tmp_path):
    status = {"generated": "2027-01-15T08:00:00+0000", "ssh_profile": "final",
              "last24h": {"login_success": 3}, "services": {"ufw": "active", "fail2ban.service": "active"},
              "fail2ban_banned": ["203.0.113.5", "junk"],
              "last_logins": [{"user": "alice", "src": "127.0.0.1", "method": "publickey", "key_type": "ED25519",
                               "via": "nexus-tailnet", "time": "2027-01-15 07:59:00"}]}
    m, helper, local, alerts, clock, db = _mon(tmp_path, status)
    helper.down = True
    local.ss = SS_TEXT
    run(m.run_all())
    run(m.slow_cycle())                                  # second import must not duplicate the login
    assert m.state["helper"]["available"] is False
    assert len(m.ports()) == 4 and m.state["listening_source"] == "local"
    logins = m.ssh_events(kind="success")
    assert len(logins) == 1 and logins[0]["username"] == "alice"
    assert m.state["ufw"]["active"] is True and m.state["ufw"]["source"] == "status.json"
    assert m.state["fail2ban"]["banned"] == ["203.0.113.5"]
    ov = m.overview()
    assert ov["helper"]["available"] is False and ov["nexus_security"]["ssh_profile"] == "final"
    assert m.state["errors"] == {}


def test_file_integrity_baseline_change_and_accept(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    files = {"/etc/sudoers": {"sha256": "a" * 64, "mode": "-r--r-----", "uid": 0, "gid": 0},
             "/etc/hosts": {"sha256": "b" * 64, "mode": "-rw-r--r--", "uid": 0, "gid": 0},
             "/etc/shadow": {"error": "Permission denied"}}
    helper.answers["files"] = lambda p: {"ok": True, "files": files}
    run(m.check_files())
    assert alerts == [] and m.state["integrity"]["changes"] == []
    files["/etc/sudoers"] = {**files["/etc/sudoers"], "sha256": "c" * 64}
    files["/etc/ld.so.preload"] = {"sha256": "d" * 64, "mode": "-rw-r--r--", "uid": 0, "gid": 0}
    run(m.check_files())
    run(m.check_files())                                   # same change again: no second alert
    assert {a.title for a in alerts} == {"Integritas: file berubah /etc/sudoers", "Integritas: file baru /etc/ld.so.preload"}
    assert all(a.severity == "critical" for a in alerts)
    assert {c["path"] for c in m.state["integrity"]["changes"]} == {"/etc/sudoers", "/etc/ld.so.preload"}
    run(m.accept_baseline("files"))
    assert m.state["integrity"]["changes"] == []


def test_identity_new_root_user_and_sudo_member(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    run(m.check_identity())
    assert alerts == []
    local.texts["/etc/passwd"] += "toor:x:0:0::/root:/bin/sh\nsvc:x:998:998::/:/usr/sbin/nologin\n"
    local.texts["/etc/group"] = "sudo:x:27:alice,mallory\n"
    run(m.check_identity())
    run(m.check_identity())
    by_title = {a.title: a for a in alerts}
    assert by_title["User baru: toor"].severity == "critical"
    assert by_title["User baru: svc"].severity == "info"
    assert by_title["mallory ditambahkan ke grup sudo"].severity == "critical"
    assert len(alerts) == 3


def test_fail2ban_new_bans_after_first_sync(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    jail = "Status for the jail: sshd\n|- Currently failed: 0\n`- Banned IP list:   203.0.113.5"
    helper.answers["fail2ban"] = {"ok": True, "overview": "", "jails": {"sshd": {"status": jail, "ignoreip": "127.0.0.1/8"}}}
    lines = ["2026-12-17 09:30:01,1 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.5"]
    helper.answers["fail2ban_log"] = lambda p: {"ok": True, "lines": list(lines)}
    run(m.check_fail2ban())
    assert alerts == [] and len(m.bans()) == 1                       # history only
    lines.append("2026-12-17 09:40:01,1 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.6")
    run(m.check_fail2ban())
    assert [a.dedup_key for a in alerts] == ["f2b-ban:203.0.113.6"]
    assert m.state["fail2ban"]["jails"]["sshd"]["ignoreip"] == ["127.0.0.1/8"]


def test_ufw_inactive_and_rule_change(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    helper.answers["ufw"] = {"ok": True, "verbose": UFW_VERBOSE, "numbered": UFW_NUMBERED}
    run(m.check_ufw())
    assert alerts == []
    helper.answers["ufw"] = {"ok": True, "verbose": UFW_VERBOSE, "numbered": UFW_NUMBERED.replace("8000 ", "9000 ")}
    run(m.check_ufw())
    run(m.check_ufw())
    assert [a.dedup_key for a in alerts] == ["ufw-rules"] and m.state["ufw"]["changed"]
    run(m.accept_baseline("ufw"))
    assert not m.state["ufw"]["changed"]
    helper.answers["ufw"] = {"ok": True, "verbose": "Status: inactive\n", "numbered": ""}
    run(m.check_ufw())
    assert alerts[-1].dedup_key == "ufw-inactive" and alerts[-1].severity == "critical"


def test_heavy_process_and_connection_surge(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    m.update_settings({"heavy_samples": 3, "conn_surge_min": 10})
    m.proc.rows = [{"pid": 7, "comm": "miner", "cpu": 99.0, "rss": 1}, {"pid": 8, "comm": "idle", "cpu": 1.0, "rss": 2}]
    for _ in range(4):
        run(m.check_processes())
    assert [a.title for a in alerts] == ["Proses berat: miner"]
    alerts.clear()
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
    for _ in range(12):                                    # normal: ~4 connections per sample
        clock.t += 60
        run(m.check_ports())
    many = "".join(f"tcp ESTAB 0 0 192.168.1.5:22 198.51.100.{i}:5{i:04d}\n" for i in range(60))
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT + many}
    for _ in range(3):
        clock.t += 60
        run(m.check_ports())
    assert [a.dedup_key for a in alerts] == ["conn_surge"]


def test_outbound_learning_then_alert(tmp_path):
    m, helper, local, alerts, clock, db = _mon(tmp_path)
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
    run(m.check_ports())                                   # learning starts (curl -> 443, '-' -> 4444)
    clock.t += 25 * 3600
    odd = 'tcp ESTAB 0 0 192.168.1.5:41010 45.33.32.156:6667 users:(("bash",pid=66,fd=3))\n'
    helper.answers["ports"] = {"ok": True, "text": SS_TEXT + odd}
    run(m.check_ports())
    assert [a.dedup_key for a in alerts] == ["outbound:bash:6667"]


def test_settings_validation():
    s = validate_sec_settings({"bruteforce_count": 8, "ignore_networks": ["192.168.1.0/24"]})
    assert s["bruteforce_count"] == 8 and s["portscan_ports"] == 10
    for bad in ({"bruteforce_count": 1}, {"nope": 1}, {"ignore_networks": ["not-a-net"]}, {"outbound_alerts": "yes"},
                {"conn_surge_factor": True}):
        with pytest.raises(ServerSecurityError):
            validate_sec_settings(bad)


def test_hardening_checklist_statuses():
    state = {"sshd": {"permitrootlogin": "no", "passwordauthentication": "yes", "maxauthtries": "6"},
             "ufw": {"active": True, "default": "deny (incoming), allow (outgoing)", "source": "helper"},
             "fail2ban": {"active": True, "jails": {"sshd": {}}}, "helper": {"available": True},
             "audit": {"installed": False}, "aide": {"installed": None}}
    items = {i["key"]: i for i in hardening_checklist(state, [])}
    assert items["root_login"]["status"] == "pass" and items["password_auth"]["status"] == "fail"
    assert items["max_auth"]["status"] == "fail" and items["x11"]["status"] == "unknown"
    assert items["ufw_default"]["status"] == "pass" and items["f2b_sshd"]["status"] == "pass"
    assert items["auditd"]["status"] == "fail" and items["aide"]["status"] == "unknown"
    assert "/opt/nexus-security/scripts/apply_ssh.sh" in items["password_auth"]["fix"]


# ============================================================================ notifications
def _nm(tmp_path):
    db = Database(tmp_path / "n.db")
    db.migrate()
    secrets = SecretStore(db, Cipher(os.urandom(32)))
    return NotificationManager(db, secrets, hostname="nexus-test", clock=lambda: T0), db, secrets


def test_local_only_alert_is_stored_but_not_queued(tmp_path):
    nm, db, secrets = _nm(tmp_path)
    secrets.set(ch.SECRET_NAMES["webhook"], "https://example.org/hook")
    nm.update_settings({"channels": {"webhook": {"enabled": True, "min_severity": "info"}}})
    run(nm.notify(Alert("security.ssh", "critical", "a", "m", "server-security", "k1", external=False)))
    assert db.query("SELECT * FROM notification_deliveries") == []
    run(nm.notify(Alert("security.ssh", "critical", "b", "m", "server-security", "k2")))
    assert len(db.query("SELECT * FROM notification_deliveries")) == 1
    assert db.query_one("SELECT COUNT(*) AS n FROM notifications")["n"] == 2


class FakeSMTP:
    sent = []

    def __init__(self, chan):
        self.chan = chan
        self.log = []

    def ehlo(self):
        self.log.append("ehlo")

    def starttls(self, context=None):
        assert context is not None and context.check_hostname       # certificate verified
        self.log.append("starttls")

    def login(self, user, password):
        self.log.append(("login", user, password))

    def send_message(self, msg):
        FakeSMTP.sent.append((msg, self.log))
        return {}

    def quit(self):
        pass


def test_email_channel_settings_and_delivery(tmp_path):
    nm, db, secrets = _nm(tmp_path)
    nm.smtp_factory = FakeSMTP
    FakeSMTP.sent.clear()
    with pytest.raises(NotificationError):                          # plain SMTP to a public host is refused
        nm.update_settings({"channels": {"email": {"smtp_host": "smtp.example.org", "smtp_port": 25, "security": "none",
                                                   "from_addr": "nexus@example.org", "to": ["a@example.org"]}}})
    with pytest.raises(NotificationError):
        nm.update_settings({"channels": {"email": {"smtp_host": "smtp.example.org", "from_addr": "x", "to": ["a@example.org"]}}})
    nm.update_settings({"channels": {"email": {"enabled": True, "smtp_host": "smtp.example.org", "smtp_port": 587,
                                               "security": "starttls", "username": "nexus@example.org",
                                               "from_addr": "nexus@example.org", "to": "a@example.org; b@example.org",
                                               "min_severity": "info"}}})
    res = run(nm.send_test("email"))
    assert res == {"ok": False, "detail": "e-mail: SMTP password is not set"}
    secrets.set(ch.SECRET_NAMES["email"], "app-password")
    res = run(nm.send_test("email"))
    assert res["ok"] and res["detail"] == "sent to 2/2 recipient(s)"
    msg, log = FakeSMTP.sent[-1]
    assert log == ["ehlo", "starttls", "ehlo", ("login", "nexus@example.org", "app-password")]
    assert msg["To"] == "a@example.org, b@example.org" and msg["Subject"].startswith("[NEXUS · INFO]")
    pub = nm.public_settings()["channels"]["email"]
    assert pub["password_set"] is True and "app-password" not in json.dumps(nm.public_settings())
    # queued delivery goes through the same channel
    run(nm.notify(Alert("security.ports", "warning", "Port baru", "x", "server-security", "p1")))
    nm.clock = lambda: T0 + 1
    run(nm.deliver_due())
    assert db.query_one("SELECT status FROM notification_deliveries WHERE channel='email'")["status"] == "sent"


def test_email_errors_never_echo_password(tmp_path):
    import smtplib

    class Broken(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPResponseException(454, f"temporary failure for {password}".encode())
    chan = ch.EmailChannel("smtp.example.org", 465, "ssl", "u@example.org", "hunter2-secret", "u@example.org",
                           ["a@example.org"], smtp_factory=Broken)
    with pytest.raises(ch.ChannelError) as e:
        run(chan.send("hi"))
    assert "hunter2-secret" not in str(e.value) and e.value.retry


def test_old_settings_without_email_still_load():
    s = validate_settings({"channels": {"telegram": {"enabled": False}}})
    assert s["channels"]["email"]["enabled"] is False and s["rules"]["security.ssh"] is True


# ============================================================================ API
def _app(settings):
    app = _security_app(settings)
    app.state.notifications._health_alerts = lambda snap: []
    return app


def test_api_permissions_and_endpoints(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app, "viewer1", "viewer")
        assert client.get("/api/server-security/overview").status_code == 403
        assert client.get("/api/server-security/ports").status_code == 403
        client.cookies.clear()
        login(client, app)
        mon = app.state.server_security
        mon.helper = FakeHelper()
        mon.helper.answers["ports"] = {"ok": True, "text": SS_TEXT}
        mon.local = FakeLocal()
        mon.proc = FakeProc()
        r = client.post("/api/server-security/refresh")
        assert r.status_code == 200, r.text
        ov = client.get("/api/server-security/overview").json()
        assert ov["ports"]["listening"] == 4 and ov["helper"]["available"] is True
        for path in ("ports", "ssh", "suspicious", "bans", "firewall", "events", "connections", "processes",
                     "integrity", "hardening", "settings", "events?kind=admin", "ssh?kind=failed"):
            assert client.get(f"/api/server-security/{path}").status_code == 200, path
        assert client.get("/api/server-security/ssh?kind=bogus").status_code == 422
        assert client.get("/api/server-security/events?kind=DROP%20TABLE").status_code == 422
        assert client.put("/api/server-security/settings", json={"bruteforce_count": 1}).status_code == 400
        assert client.put("/api/server-security/settings", json={"bruteforce_count": 7}).json()["bruteforce_count"] == 7
        assert client.post("/api/server-security/baseline/ports").json() == {"accepted": ["ports"]}
        assert client.post("/api/server-security/baseline/everything").status_code == 422
        csv_ = client.get("/api/server-security/export/ports")
        assert csv_.status_code == 200 and csv_.text.startswith("proto,address,port")
        actions = {r["action"] for r in app.state.engine.db.query("SELECT action FROM audit_logs")}
        assert {"server_security.settings", "server_security.baseline", "server_security.refresh",
                "server_security.export"} <= actions


def test_api_operator_cannot_change_settings(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app, "op1", "operator")
        assert client.put("/api/server-security/settings", json={"bruteforce_count": 7}).status_code == 403
        assert client.post("/api/server-security/baseline/all").status_code == 403
        assert client.post("/api/server-security/refresh").status_code == 403


def test_email_password_endpoint(settings):
    app = _app(settings)
    with TestClient(app) as client:
        login(client, app)
        assert client.put("/api/notifications/channels/email/password", json={"value": "a\nb"}).status_code == 400
        assert client.put("/api/notifications/channels/email/password", json={"value": "s3cr3t-pw"}).json() == {"stored": True}
        s = client.get("/api/notifications/settings").json()
        assert s["channels"]["email"]["password_set"] is True and "s3cr3t-pw" not in json.dumps(s)
        assert client.delete("/api/notifications/channels/email").json()["removed"] is True


def test_export_cells_are_spreadsheet_safe():
    from api.server_security_api import _cell
    assert _cell("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0" and _cell("-1") == "'-1" and _cell(["a", "b"]) == "a b"


def test_websocket_restricts_serversec_topics():
    from types import SimpleNamespace

    from api.websocket import WebSocketHub
    viewer = SimpleNamespace(can=lambda perm: perm == "view")
    admin = SimpleNamespace(can=lambda perm: True)
    assert not WebSocketHub.allowed(viewer, "serversec.event", {})
    assert WebSocketHub.allowed(admin, "serversec.event", {})
