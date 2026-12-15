import asyncio
import json
import logging
import os
from pathlib import Path

import pytest

from config import ConfigError, load_settings
from core.engine import NexusEngine
from core.event_manager import EventManager
from core.logging_setup import JsonFormatter, redact
from core.scheduler import Scheduler
from core.system_health import SystemHealth, cpu_times, memory


# ---------------- config ----------------

def test_config_yaml_and_env_override(tmp_path, monkeypatch):
    y = tmp_path / "n.yaml"
    y.write_text("port: 8100\nlog_level: debug\ndata_dir: %s\ncustom_key: 1\n" % (tmp_path / "d"))
    monkeypatch.setenv("NEXUS_PORT", "8200")
    monkeypatch.delenv("NEXUS_DATA_DIR", raising=False)     # set by conftest for isolation; this test reads yaml
    monkeypatch.delenv("NEXUS_LOG_DIR", raising=False)
    s = load_settings(yaml_path=y, env_file=tmp_path / "missing.env")
    assert s.port == 8200                      # env wins over yaml
    assert s.log_level == "DEBUG"
    assert s.db_path == tmp_path / "d" / "nexus.db"
    assert s.extra == {"custom_key": 1}


@pytest.mark.parametrize("content", ["port: 70000\n", "port: abc\n", "log_level: LOUD\n", "retention_days: 0\n", "- a\n"])
def test_config_rejects_invalid(tmp_path, monkeypatch, content):
    monkeypatch.delenv("NEXUS_PORT", raising=False)
    y = tmp_path / "n.yaml"
    y.write_text(content)
    with pytest.raises(ConfigError):
        load_settings(yaml_path=y, env_file=tmp_path / "missing.env")


# ---------------- logging ----------------

def test_redaction():
    assert redact("rtsp://admin:S3cret!@192.168.1.100:554/sub") == "rtsp://admin:***@192.168.1.100:554/sub"
    assert "hunter2" not in redact("login password=hunter2 ok")
    assert "abc123" not in redact('token: "abc123"')
    assert redact("key tskey-auth-kABC-123") == "key tskey-***"


def test_json_formatter_redacts_context():
    rec = logging.LogRecord("t", logging.INFO, __file__, 1, "cam rtsp://u:p4ss@h/x", None, None)
    rec.ctx = {"url": "rtsp://u:p4ss@h/x"}
    out = json.loads(JsonFormatter().format(rec))
    assert "p4ss" not in json.dumps(out)


# ---------------- events ----------------

def test_event_wildcards_and_isolation():
    async def run():
        em = EventManager()
        got = []
        em.subscribe("device.*", lambda e: got.append(("prefix", e.topic)))
        em.subscribe("*", lambda e: got.append(("all", e.topic)))

        def boom(e):
            raise RuntimeError("handler bug")
        em.subscribe("device.new", boom)

        async def async_handler(e):
            got.append(("async", e.topic))
        em.subscribe("device.new", async_handler)

        await em.publish("device.new", {"ip": "1.2.3.4"})
        await em.publish("system.health", {})
        return em, got

    em, got = asyncio.run(run())
    assert ("prefix", "device.new") in got and ("all", "device.new") in got
    assert ("async", "device.new") in got           # still ran after the failing handler
    assert ("prefix", "system.health") not in got and ("all", "system.health") in got
    assert em.handler_errors == 1
    assert em.recent(10, "device")[0]["payload"] == {"ip": "1.2.3.4"}


# ---------------- scheduler ----------------

def test_scheduler_failure_isolation_and_timeout():
    async def run():
        sch = Scheduler()
        counter = {"ok": 0}

        async def ok():
            counter["ok"] += 1

        async def bad():
            raise ValueError("broken module")

        async def slow():
            await asyncio.sleep(5)

        sch.add_job("ok", ok, 0.05)
        sch.add_job("bad", bad, 0.05)
        sch.add_job("slow", slow, 0.05, timeout=0.1)
        await sch.start()
        await asyncio.sleep(0.5)
        await sch.stop()
        return sch, counter

    sch, counter = asyncio.run(run())
    st = {j["name"]: j for j in sch.status()}
    assert counter["ok"] >= 5                       # healthy job unaffected
    assert st["bad"]["failure_count"] >= 1 and "broken module" in st["bad"]["last_error"]
    assert st["slow"]["last_error"].startswith("timeout")
    assert st["bad"]["failure_count"] < counter["ok"]   # backoff slowed the failing job
    assert not any(j["active"] for j in st.values())


def test_scheduler_rejects_duplicates_and_bad_interval():
    sch = Scheduler()

    async def f():
        return None
    sch.add_job("a", f, 1)
    with pytest.raises(ValueError):
        sch.add_job("a", f, 1)
    with pytest.raises(ValueError):
        sch.add_job("b", f, 0)


# ---------------- system health ----------------

def test_system_health_real_values(tmp_path):
    h = SystemHealth(tmp_path)
    first = h.snapshot()
    assert first["cpu_percent"] is None             # no fabricated first value
    sum(i for i in range(200000))
    second = h.snapshot()
    assert 0.0 <= second["cpu_percent"] <= 100.0
    mem = memory()
    assert mem["total"] > 0 and 0 <= mem["percent"] <= 100
    assert second["cpu_count"] == os.cpu_count()
    assert second["nexus_rss"] > 0 and second["disk"]["total"] > 0


def test_cpu_times_parses_fake_proc(tmp_path):
    (tmp_path / "stat").write_text("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 1 1 1\n")
    idle, total = cpu_times(tmp_path)
    assert idle == 850 and total == 1000


# ---------------- engine ----------------

def test_engine_isolates_failing_module(settings):
    class Good:
        name = "good"
        started = stopped = False

        async def start(self, engine):
            self.started = True

        async def stop(self):
            self.stopped = True

    class Bad:
        name = "bad"

        async def start(self, engine):
            raise RuntimeError("remote access down")

        async def stop(self):
            raise AssertionError("must not be called")

    async def run():
        eng = NexusEngine(settings)
        good = Good()
        eng.register_module(Bad())
        eng.register_module(good)
        await eng.start()
        await asyncio.sleep(0.1)
        status = eng.status()
        await eng.stop()
        await eng.start()                       # restart must not fail on duplicate jobs
        await eng.stop()
        return good, status, eng

    good, status, eng = asyncio.run(run())
    assert good.started and good.stopped
    assert status["modules"]["bad"]["state"] == "failed"
    assert status["modules"]["good"]["state"] == "running"
    assert eng.latest_health is not None
    assert Path(settings.db_path).exists()


def test_run_command_cancel_kills_child():
    import asyncio
    import os
    from core.commands import run_command

    async def main():
        task = asyncio.create_task(run_command("sleep", "30.4711", timeout=60))
        await asyncio.sleep(0.3)
        pids = [int(x) for x in os.popen("pgrep -f 'sleep 30.4711$'").read().split()]
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return pids

    pids = asyncio.run(main())
    assert pids
    for pid in pids:
        try:
            os.kill(pid, 0)
            alive = open(f"/proc/{pid}/stat").read().split()[2] != "Z"
        except ProcessLookupError:
            alive = False
        assert not alive, f"child {pid} still running after cancellation"


def test_http_clients_share_one_tls_context():
    """Regression (Tahap 15): a TLS context per client leaked ~0.6 MB native memory per periodic check."""
    import ssl
    from core.http import client, tls_context
    a, b = client(timeout=1), client(timeout=1, verify=False)
    assert isinstance(tls_context(), ssl.SSLContext) and tls_context() is tls_context()
    assert a._transport._pool._ssl_context is tls_context()
    assert b._transport._pool._ssl_context is not tls_context()


def test_no_direct_httpx_clients_in_service_code():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    offenders = []
    for p in root.rglob("*.py"):
        rel = p.relative_to(root)
        if rel.parts[0] in (".venv", "tests", "acceptance", "data", "logs") or str(rel) == "core/http.py":
            continue
        if "httpx.AsyncClient(" in p.read_text():
            offenders.append(str(rel))
    assert offenders == [], "use core.http.client() so the TLS context is shared"


def test_outgoing_http_urls_with_tokens_never_reach_the_logs(tmp_path, caplog):
    import logging
    from core.logging_setup import setup_logging
    token = "123456789:AAH" + "x" * 32
    assert token not in redact(f"POST https://api.telegram.org/bot{token}/sendMessage failed")
    setup_logging(tmp_path)
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING
