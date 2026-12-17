#!/usr/bin/python3
"""nexus-sec: read-only root helper for NEXUS Server Security monitoring.

NEXUS runs as an unprivileged user. Some facts about the server can only be read by root: the process behind each
listening port, UFW status and rules, Fail2ban jails/bans, the effective sshd configuration, the kernel/sshd journal
and the hashes of protected files (sudoers, shadow). This helper answers a FIXED set of read-only questions over a
unix socket, nothing else:

- it never changes the system (no ufw/fail2ban/sshd writes, no bans/unbans, no service control);
- it never runs a command built from request data: every command line is a constant; the only request values are
  numbers (limits, timestamps) and a journal cursor, all validated, and they are passed as separate argv items;
- it answers only the users allowed with --allow-user (checked with SO_PEERCRED);
- one failing source (e.g. fail2ban not installed) fails only its own operation.

Python standard library only (runs with /usr/bin/python3 outside the NEXUS virtualenv).
"""
from __future__ import annotations

import argparse
import asyncio
import glob
import hashlib
import json
import logging
import os
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VERSION = "1"
MAX_REQUEST = 64 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
CURSOR_RE = re.compile(r"^[A-Za-z0-9=;_\-]{1,512}$")
JAIL_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}

# files whose integrity is watched (hash + metadata only; content is never returned)
WATCHED_FILES = (
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/etc/sudoers", "/etc/sudoers.d/*",
    "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
    "/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf", "/etc/default/ufw",
    "/etc/fail2ban/jail.local", "/etc/fail2ban/jail.d/*",
    "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
    "/etc/crontab", "/etc/cron.d/*", "/etc/hosts", "/etc/resolv.conf", "/etc/pam.d/sshd", "/etc/pam.d/sudo",
    "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/ld.so.preload",
)
MAX_WATCHED = 400
MAX_HASH_BYTES = 8 * 1024 * 1024

SSHD_KEYS = ("port", "listenaddress", "permitrootlogin", "passwordauthentication", "pubkeyauthentication",
             "kbdinteractiveauthentication", "authenticationmethods", "permitemptypasswords", "maxauthtries",
             "maxsessions", "logingracetime", "maxstartups", "allowusers", "allowgroups", "denyusers", "denygroups",
             "x11forwarding", "allowtcpforwarding", "allowagentforwarding", "permittunnel", "gatewayports",
             "clientaliveinterval", "clientalivecountmax", "loglevel", "usepam", "ciphers", "macs", "kexalgorithms",
             "hostkeyalgorithms", "pubkeyacceptedalgorithms", "permituserenvironment")
AUDIT_KEYS = ("nexus-ssh", "nexus-identity", "nexus-sudo", "nexus-firewall", "nexus-cron", "nexus-sensitive",
              "nexus-systemd", "nexus-modules")
AIDE_REPORT = "/var/log/nexus-aide/latest.log"
FAIL2BAN_LOGS = ("/var/log/fail2ban.log", "/var/log/fail2ban.log.1")
F2B_LINE_RE = re.compile(r"\b(Ban|Unban|Restore Ban|Found|Increase Ban)\b")

log = logging.getLogger("nexus-sec")


class OpError(Exception):
    pass


# ------------------------------------------------------------------ helpers
def run(argv: list[str], timeout: float = 20) -> str:
    """Run a constant command line; return stdout (capped). Raises OpError with a short message."""
    if not shutil.which(argv[0], path=ENV["PATH"]):
        raise OpError(f"{argv[0]} is not installed")
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, env=ENV, check=False)
    except subprocess.TimeoutExpired:
        raise OpError(f"{argv[0]} timed out") from None
    except OSError as exc:
        raise OpError(f"{argv[0]}: {exc.strerror or exc}") from None
    if r.returncode != 0:
        err = r.stderr.decode(errors="replace").strip().splitlines()
        raise OpError(f"{argv[0]} failed (rc={r.returncode}): {err[-1][:200] if err else ''}")
    return r.stdout[:MAX_OUTPUT].decode(errors="replace")


def _int(req: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    v = req.get(key, default)
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise OpError(f"{key} must be a number {lo}-{hi}")
    return int(v)


def _cursor(req: dict[str, Any]) -> str | None:
    c = req.get("cursor")
    if c in (None, ""):
        return None
    if not isinstance(c, str) or not CURSOR_RE.fullmatch(c):
        raise OpError("invalid journal cursor")
    return c


def _journal(match: list[str], req: dict[str, Any], keep=lambda msg: True) -> dict[str, Any]:
    """Incremental journal read: after `cursor`, or since `since` (epoch seconds, default: 24 h ago)."""
    limit = _int(req, "limit", 2000, 1, 20000)
    cursor = _cursor(req)
    # oldest first; reading stops after `limit` lines so the next call continues at the returned cursor
    # (journalctl -n would return the NEWEST lines and silently skip the ones in between)
    argv = ["journalctl", "--no-pager", "-o", "json", "--output-fields=MESSAGE,_COMM,_PID"]
    if cursor:
        argv += ["--after-cursor", cursor]
    else:
        since = _int(req, "since", int(time.time()) - 86400, 0, 2 ** 40)
        argv += ["--since", f"@{since}"]
    lines = _read_lines(argv + match, limit, timeout=30)
    entries, last = [], cursor
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        last = d.get("__CURSOR") or last
        msg = d.get("MESSAGE")
        if isinstance(msg, list):                       # journal binary-safe encoding of non-UTF-8 text
            msg = bytes(x for x in msg if isinstance(x, int) and 0 <= x < 256).decode(errors="replace")
        if not isinstance(msg, str) or not keep(msg):
            continue
        try:
            ts = int(d.get("__REALTIME_TIMESTAMP", "0")) / 1e6
        except ValueError:
            ts = 0.0
        entries.append({"ts": ts, "msg": msg[:1000], "comm": str(d.get("_COMM") or "")[:32]})
    return {"entries": entries, "cursor": last, "more": len(lines) >= limit}


def _read_lines(argv: list[str], limit: int, timeout: float) -> list[str]:
    """First `limit` stdout lines of a constant command (the process is stopped once enough was read)."""
    if not shutil.which(argv[0], path=ENV["PATH"]):
        raise OpError(f"{argv[0]} is not installed")
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
    except OSError as exc:
        raise OpError(f"{argv[0]}: {exc.strerror or exc}") from None
    out: list[str] = []
    size = 0
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            out.append(raw.decode(errors="replace"))
            size += len(raw)
            if len(out) >= limit or size > MAX_OUTPUT or time.monotonic() > deadline:
                break
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            err = b""
    if proc.returncode not in (0, -9) and not out:
        msg = err.decode(errors="replace").strip().splitlines()
        raise OpError(f"{argv[0]} failed (rc={proc.returncode}): {msg[-1][:200] if msg else ''}")
    return out


def _file_info(path: str) -> dict[str, Any]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"missing": True}
    except OSError as exc:
        return {"error": exc.strerror or str(exc)}
    info: dict[str, Any] = {"mode": stat.filemode(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                            "size": st.st_size, "mtime": st.st_mtime}
    if stat.S_ISLNK(st.st_mode):
        try:
            info["link"] = os.readlink(path)
        except OSError:
            pass
        return info
    if not stat.S_ISREG(st.st_mode):
        return info
    if st.st_size > MAX_HASH_BYTES:
        info["sha256"] = None
        info["note"] = "too large to hash"
        return info
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        info["sha256"] = h.hexdigest()
    except OSError as exc:
        info["error"] = exc.strerror or str(exc)
    return info


# ------------------------------------------------------------------ operations
def op_status(req: dict[str, Any]) -> dict[str, Any]:
    tools = {t: bool(shutil.which(t, path=ENV["PATH"])) for t in
             ("ss", "ufw", "fail2ban-client", "journalctl", "sshd", "ausearch", "aide")}
    return {"version": VERSION, "tools": tools, "aide_report": os.path.exists(AIDE_REPORT), "time": time.time()}


def op_ports(req: dict[str, Any]) -> dict[str, Any]:
    """All TCP/UDP sockets (listening and connected) with the owning process."""
    return {"text": run(["ss", "-H", "-tunap"])}


def op_ssh_journal(req: dict[str, Any]) -> dict[str, Any]:
    return _journal(["_SYSTEMD_UNIT=ssh.service", "+", "SYSLOG_IDENTIFIER=sshd-session", "+",
                     "SYSLOG_IDENTIFIER=sshd"], req)


def op_ufw_blocks(req: dict[str, Any]) -> dict[str, Any]:
    return _journal(["_TRANSPORT=kernel"], req, keep=lambda m: "[UFW BLOCK]" in m)


_SUDO_RE = re.compile(r"^\s*(?P<user>[a-z_][a-z0-9_.-]{0,31}) : (?P<what>.*)$")


def sudo_entry(msg: str) -> dict[str, Any] | None:
    """Reduce a sudo journal line to who / as whom / which program. Arguments are dropped on purpose: command lines
    can contain passwords or tokens and must never reach the dashboard."""
    m = _SUDO_RE.match(msg)
    if m:
        what = m.group("what")
        fields = dict(re.findall(r"\b(TTY|USER|COMMAND)=([^;]*)", what))
        cmd = (fields.get("COMMAND") or "").strip().split(" ")[0]
        if "NOT in sudoers" in what:
            kind = "not_in_sudoers"
        elif "incorrect password" in what:
            kind = "incorrect_password"
        elif "COMMAND=" in what:
            kind = "command"
        else:
            return None
        return {"kind": kind, "user": m.group("user"), "runas": (fields.get("USER") or "").strip()[:32] or None,
                "tty": (fields.get("TTY") or "").strip()[:32] or None, "command": os.path.basename(cmd)[:64] or None}
    if "pam_unix(sudo:auth): authentication failure" in msg:
        u = re.search(r"\buser=([a-z_][a-z0-9_.-]{0,31})", msg) or re.search(r"\blogname=([a-z_][a-z0-9_.-]{0,31})", msg)
        return {"kind": "auth_failure", "user": u.group(1) if u else None, "runas": None, "tty": None, "command": None}
    return None


def op_sudo_journal(req: dict[str, Any]) -> dict[str, Any]:
    res = _journal(["SYSLOG_IDENTIFIER=sudo"], req)
    entries = []
    for e in res["entries"]:
        s = sudo_entry(e["msg"])
        if s:
            entries.append({"ts": e["ts"], **s})
    return {"entries": entries, "cursor": res["cursor"], "more": res["more"]}


def op_ufw(req: dict[str, Any]) -> dict[str, Any]:
    return {"verbose": run(["ufw", "status", "verbose"]), "numbered": run(["ufw", "status", "numbered"])}


def op_fail2ban(req: dict[str, Any]) -> dict[str, Any]:
    overview = run(["fail2ban-client", "status"])
    m = re.search(r"Jail list:\s*(.*)", overview)
    jails = [j.strip() for j in (m.group(1).split(",") if m else []) if JAIL_RE.fullmatch(j.strip())]
    out: dict[str, Any] = {"overview": overview, "jails": {}}
    for jail in jails[:20]:
        info: dict[str, Any] = {}
        try:
            info["status"] = run(["fail2ban-client", "status", jail])
            for key in ("ignoreip", "maxretry", "bantime", "findtime"):
                info[key] = run(["fail2ban-client", "get", jail, key]).strip()
        except OpError as exc:
            info["error"] = str(exc)
        out["jails"][jail] = info
    return out


def op_fail2ban_log(req: dict[str, Any]) -> dict[str, Any]:
    """Ban/Unban/Found lines of the Fail2ban log newer than `since` (epoch seconds)."""
    since = _int(req, "since", int(time.time()) - 7 * 86400, 0, 2 ** 40)
    limit = _int(req, "limit", 5000, 1, 20000)
    since_txt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since))
    lines: list[str] = []
    for path in reversed(FAIL2BAN_LOGS):                      # older file first
        try:
            with open(path, "r", errors="replace") as f:
                for line in f:
                    if line[:19] > since_txt and F2B_LINE_RE.search(line):
                        lines.append(line.rstrip("\n")[:500])
        except OSError:
            continue
    return {"lines": lines[-limit:], "truncated": len(lines) > limit}


def op_sshd(req: dict[str, Any]) -> dict[str, Any]:
    text = run(["sshd", "-T"])
    eff: dict[str, str] = {}
    for line in text.splitlines():
        k, _, v = line.partition(" ")
        if k in SSHD_KEYS:
            eff[k] = f"{eff[k]} {v}".strip() if k in eff and k in ("listenaddress", "port") else v
    return {"effective": eff}


def op_files(req: dict[str, Any]) -> dict[str, Any]:
    paths: list[str] = []
    for pattern in WATCHED_FILES:
        found = sorted(glob.glob(pattern)) if any(c in pattern for c in "*?[") else [pattern]
        paths.extend(found)
    paths = list(dict.fromkeys(paths))[:MAX_WATCHED]
    return {"files": {p: _file_info(p) for p in paths}}


def op_audit(req: dict[str, Any]) -> dict[str, Any]:
    """auditd events per NEXUS rule key since `since` (CSV from ausearch), when auditd is installed."""
    if not shutil.which("ausearch", path=ENV["PATH"]):
        raise OpError("auditd is not installed")
    since = _int(req, "since", int(time.time()) - 3600, 0, 2 ** 40)
    lt = time.localtime(since)
    start = [time.strftime("%m/%d/%y", lt), time.strftime("%H:%M:%S", lt)]   # C locale %x / %X
    out: dict[str, Any] = {}
    for key in AUDIT_KEYS:
        try:
            out[key] = run(["ausearch", "-k", key, "--start", *start, "--format", "csv"], timeout=30)[:200_000]
        except OpError as exc:
            # ausearch exits 1 with "<no matches>" when nothing happened: not an error
            out[key] = "" if "rc=1" in str(exc) else {"error": str(exc)}
    return {"keys": out}


def op_aide(req: dict[str, Any]) -> dict[str, Any]:
    try:
        st = os.stat(AIDE_REPORT)
        with open(AIDE_REPORT, "r", errors="replace") as f:
            f.seek(max(0, st.st_size - 300_000))
            text = f.read()
    except FileNotFoundError:
        raise OpError("no AIDE report yet (scripts/install-auditd-aide.sh not run, or the first check is pending)") from None
    except OSError as exc:
        raise OpError(f"AIDE report: {exc.strerror or exc}") from None
    return {"text": text, "mtime": st.st_mtime}


OPS = {"status": op_status, "ports": op_ports, "ssh_journal": op_ssh_journal, "ufw_blocks": op_ufw_blocks,
       "sudo_journal": op_sudo_journal, "ufw": op_ufw, "fail2ban": op_fail2ban, "fail2ban_log": op_fail2ban_log, "sshd": op_sshd,
       "files": op_files, "audit": op_audit, "aide": op_aide}


def handle(req: dict[str, Any]) -> dict[str, Any]:
    fn = OPS.get(req.get("op"))
    if fn is None:
        return {"ok": False, "error": f"unknown op {str(req.get('op'))[:40]!r}"}
    try:
        return {"ok": True, **fn(req)}
    except OpError as exc:
        return {"ok": False, "error": str(exc)}


# ------------------------------------------------------------------ socket server
class Server:
    def __init__(self, allowed_uids: set[int]) -> None:
        self.allowed_uids = allowed_uids
        self._slots = asyncio.Semaphore(2)            # bounded parallel work (journal reads can be heavy)

    async def client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
            try:
                line = await asyncio.wait_for(reader.readline(), 10)
            except ValueError:                        # longer than the stream limit
                line = None
            if uid not in self.allowed_uids:
                resp: dict[str, Any] = {"ok": False, "error": "not allowed"}
            elif line is None or len(line) > MAX_REQUEST:
                resp = {"ok": False, "error": "request too large"}
            else:
                try:
                    req = json.loads(line or b"{}")
                except (ValueError, RecursionError):
                    req = None
                if not isinstance(req, dict):
                    resp = {"ok": False, "error": "bad request"}
                else:
                    async with self._slots:
                        resp = await asyncio.to_thread(handle, req)
            writer.write(json.dumps(resp, default=str).encode() + b"\n")
            await writer.drain()
        except (TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def main_async(args: argparse.Namespace) -> None:
    uids = {0}
    for name in args.allow_user:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            log.warning("user %s does not exist", name)
    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    srv = Server(uids)
    old = os.umask(0o117)
    try:
        server = await asyncio.start_unix_server(srv.client, path=str(sock_path), limit=MAX_REQUEST + 2)
    finally:
        os.umask(old)
    os.chmod(sock_path, 0o660)
    if args.group:
        import grp
        try:
            gid = grp.getgrnam(args.group).gr_gid
            os.chown(sock_path, 0, gid)
            os.chown(sock_path.parent, 0, gid)
            os.chmod(sock_path.parent, 0o750)
        except (KeyError, PermissionError) as exc:
            log.warning("socket group %s not applied: %s", args.group, exc)
    log.info("nexus-sec %s listening on %s (allowed uids: %s)", VERSION, sock_path, sorted(uids))
    async with server:
        await server.serve_forever()


CHECK_OPS = ("status", "ports", "ssh_journal", "ufw_blocks", "sudo_journal", "ufw", "fail2ban", "fail2ban_log", "sshd",
             "files", "audit", "aide")


def check(sock_path: str) -> int:
    """Client mode (installer self-test): ask the RUNNING service every operation through its socket, so the result
    reflects the service sandbox. Prints one line per operation; no data is shown."""
    worst = 0
    for op in CHECK_OPS:
        req = {"op": op, "limit": 5} if op.endswith("_journal") or op == "ufw_blocks" else {"op": op}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(60)
                s.connect(sock_path)
                s.sendall(json.dumps(req).encode() + b"\n")
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = s.recv(1 << 20)
                    if not chunk:
                        break
                    buf += chunk
            res = json.loads(buf or b"{}")
        except (OSError, ValueError) as exc:
            print(f"  {op:13} ERROR  cannot query the helper: {exc}")
            return 2
        optional = op in ("audit", "aide")
        if res.get("ok"):
            print(f"  {op:13} ok")
        else:
            print(f"  {op:13} {'n/a  ' if optional else 'FAIL '} {res.get('error')}")
            worst = max(worst, 0 if optional else 1)
    return worst


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="NEXUS server security helper (root, read-only)")
    ap.add_argument("--socket", default="/run/nexus-sec/nexus-sec.sock")
    ap.add_argument("--check", action="store_true", help="query a running helper (all operations) and exit")
    ap.add_argument("--allow-user", action="append", default=None, help="may be repeated (default: nexus)")
    ap.add_argument("--group", default="nexus")
    args = ap.parse_args(argv)
    args.allow_user = args.allow_user or ["nexus"]
    return args


def main() -> None:
    args = parse_args()
    if args.check:
        sys.exit(check(args.socket))
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
