"""autoinstallfull/: guided installer (NEXUS + Tailscale + Telegram). Fake commands and a fake Telegram API only."""
import importlib.util
import io
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "autoinstallfull"
SCRIPT = DIR / "install.sh"
TOKEN = "123456789:" + "A" * 35


def bash(code, tmp_path, stdin="", **env):
    """Source the installer (main does not run) with fake commands first in PATH."""
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "FAKE": str(tmp_path), **env}
    return subprocess.run(["bash", "-c", f"source '{SCRIPT}'; LOOP_SECONDS=0.1; SVC_USER=$(id -un)\n{code}"],
                          input=stdin, env=env, capture_output=True, text=True, timeout=30)


def fake(tmp_path, name, body):
    p = tmp_path / name
    p.write_text("#!/usr/bin/env bash\n" + body)
    p.chmod(0o755)


# ------------------------------------------------------------------ installer script

def test_syntax_mode_and_loop_interval():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
    assert os.access(SCRIPT, os.X_OK)
    text = SCRIPT.read_text()
    assert "\nLOOP_SECONDS=10\n" in text
    # the system Tailscale may belong to someone else: every call must name the NEXUS socket
    for line in text.splitlines():
        if "tailscale " in line and ("timeout" in line or "as_svc" in line):
            assert '--socket="$TS_SOCK"' in line, line


def test_bad_options_are_refused():
    for args in (["--nope"], ["--admin", "a b"], ["--hostname", "Nama_Salah"]):
        assert subprocess.run(["bash", str(SCRIPT), *args], capture_output=True).returncode == 2


def test_tailscale_loop_warns_until_connected(tmp_path):
    # status: NeedsLogin four times, then waiting for approval, then connected
    fake(tmp_path, "tailscale", r'''
[[ "$1" == "--socket=/fake.sock" ]] || { echo "$*" >> "$FAKE/wrong"; exit 9; }
case "$2" in
  up) echo "$*" >> "$FAKE/up"; exec sleep 20 ;;
  status) n=$(cat "$FAKE/n" 2>/dev/null || echo 0); echo $((n + 1)) > "$FAKE/n"
    if ((n < 4)); then echo '{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/abc"}'
    elif ((n == 4)); then echo '{"BackendState":"NeedsMachineAuth"}'
    else echo '{"BackendState":"Running","Self":{"DNSName":"nexus-server.x.ts.net."}}'; fi ;;
esac''')
    r = bash('TS_SOCK=/fake.sock; wait_tailscale; [[ -z "$UP_PID" ]] && echo login-stopped', tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("PERINGATAN") == 5
    assert r.stdout.count("https://login.tailscale.com/a/abc") == 1          # link shown once, not every round
    assert "belum disetujui" in r.stdout and "TERHUBUNG: nexus-server.x.ts.net" in r.stdout
    assert "login-stopped" in r.stdout
    assert (tmp_path / "up").read_text().count("--hostname=nexus-server") == 1
    assert not (tmp_path / "wrong").exists()


def test_serve_waits_for_https_then_reports_address(tmp_path):
    fake(tmp_path, "runuser", 'shift 3; exec "$@"')
    fake(tmp_path, "tailscale", r'''
case "$2 $3" in
  "serve status") [[ -e "$FAKE/on" ]] && printf 'https://nexus-server.x.ts.net (tailnet only)\n|-- / proxy http://127.77.0.1:8000\n' ;;
  "serve --bg") if [[ -e "$FAKE/tried" ]]; then touch "$FAKE/on"; else touch "$FAKE/tried"
      printf 'Serve is not enabled on your tailnet.\nTo enable, visit:\n\n  https://login.tailscale.com/f/serve?node=n1\n'; fi ;;
esac; true''')
    r = bash('TS_SOCK=/fake.sock; wait_serve; echo "url=$TS_URL"', tmp_path)
    assert r.returncode == 0, r.stderr
    assert "https://login.tailscale.com/f/serve?node=n1" in r.stdout
    assert "url=https://nexus-server.x.ts.net" in r.stdout


def test_serve_can_be_skipped(tmp_path):
    fake(tmp_path, "runuser", "exit 1")
    fake(tmp_path, "tailscale", "exit 1")
    r = bash("TS_SOCK=/fake.sock; wait_serve; echo lanjut", tmp_path, stdin="l\n")
    assert r.returncode == 0 and "dilewati" in r.stdout and r.stdout.endswith("lanjut\n")


FAKE_TG = r'''tg() { local cmd=$1 t; shift; case $cmd in
  configured) return 1 ;;
  verify) read -r t; [[ $t == good ]] && echo rumah_bot ;;
  chats) read -r t; printf '42\tJanuar\n' ;;
  save) read -r t; echo "saved $t $*" ;;
esac; }
'''


def test_telegram_no_goes_to_next_step(tmp_path):
    r = bash(FAKE_TG + 'step_telegram; echo "hasil=$TG_RESULT"', tmp_path, stdin="mungkin\nn\n")
    assert r.returncode == 0, r.stderr
    assert "Ketik y (ya) atau n (tidak)" in r.stdout
    assert "hasil=tidak dipakai" in r.stdout and "BotFather" not in r.stdout and "saved" not in r.stdout


def test_telegram_yes_asks_again_after_a_bad_token(tmp_path):
    r = bash(FAKE_TG + 'step_telegram; echo "hasil=$TG_RESULT"', tmp_path, stdin="y\nbad\ngood\ny\ny\n")
    assert r.returncode == 0, r.stderr
    assert "token tidak dapat dipakai" in r.stdout
    assert "saved good 42 1" in r.stdout and "hasil=aktif (@rumah_bot)" in r.stdout


def test_telegram_empty_token_skips(tmp_path):
    r = bash(FAKE_TG + "step_telegram", tmp_path, stdin="y\n\n")
    assert r.returncode == 0 and "bot dilewati" in r.stdout and "saved" not in r.stdout


# ------------------------------------------------------------------ Telegram helper

class _Telegram(BaseHTTPRequestHandler):
    sent: list = []
    chat_ok = True

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = self.path.rsplit("/", 1)[1]
        code, out = 200, {"ok": True, "result": {"username": "rumah_bot", "message_id": 1}}
        if TOKEN not in self.path:
            code, out = 401, {"ok": False, "description": "Unauthorized"}
        elif method == "getUpdates":
            out["result"] = [{"message": {"date": d, "chat": {"id": i, "type": "private", "first_name": n}}}
                             for d, i, n in ((1, 7, "Lama"), (2, 42, "Januar\tX"))]
        elif method == "sendMessage":
            if self.chat_ok:
                self.sent.append(body)
            else:
                code, out = 400, {"ok": False, "description": "Bad Request: chat not found"}
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def helper(tmp_path, monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _Telegram)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr("notifications.channels.TELEGRAM_API", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NEXUS_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(_Telegram, "sent", [])
    monkeypatch.setattr(_Telegram, "chat_ok", True)
    from config import load_settings
    from database.database import Database
    settings = load_settings()
    assert str(settings.db_path).startswith(str(tmp_path))
    settings.ensure_dirs()
    Database(settings.db_path).migrate()
    spec = importlib.util.spec_from_file_location("telegram_setup", DIR / "telegram_setup.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def run(*args, token=TOKEN):
        monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
        return mod.main(list(args))
    run.mod = mod
    yield run
    server.shutdown()
    server.server_close()


def test_helper_verify_and_chats(helper, capsys):
    assert helper("verify") == 0 and capsys.readouterr().out == "rumah_bot\n"
    assert helper("chats") == 0 and capsys.readouterr().out == "42\tJanuarX\n"
    assert helper("verify", token="salah") == 1
    other = "987654321:" + "B" * 35
    assert helper("verify", token=other) == 1
    assert other not in "".join(capsys.readouterr())


def test_helper_save_tests_first_and_stores_encrypted(helper, tmp_path, monkeypatch):
    from notifications.channels import SECRET_NAMES
    monkeypatch.setattr(_Telegram, "chat_ok", False)
    assert helper("save", "42", "1") == 1 and helper("configured") == 1        # failed test message: nothing stored
    monkeypatch.setattr(_Telegram, "chat_ok", True)
    assert helper("save", "42", "1") == 0 and helper("configured") == 0
    assert _Telegram.sent[0]["chat_id"] == "42"
    nm = helper.mod.manager()
    assert nm.secrets.get(SECRET_NAMES["telegram"]) == TOKEN
    assert nm.settings_repo.get(helper.mod.telegram_bot.SETTINGS_KEY)["enabled"] is True
    assert all(TOKEN.encode() not in p.read_bytes() for p in (tmp_path / "data").rglob("*") if p.is_file())
