"""Speed test against speed.cloudflare.com (mocked): measurement, data caps, errors; bot /internet speedtest."""
import asyncio

import httpx
import pytest

from monitoring import speedtest as st


def _transport(seen, down_status=200, fail_all=False):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path, req.url.params.get("bytes")))
        assert req.url.host == "speed.cloudflare.com" and req.url.scheme == "https"
        if fail_all:
            raise httpx.ConnectError("no route")
        if req.url.path == "/__down":
            n = int(req.url.params["bytes"])
            return httpx.Response(down_status, content=b"\0" * n, headers={"cf-ray": "8f1e2d3c4b5a6978-SIN"})
        if req.url.path == "/__up":
            return httpx.Response(200, json={})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(st, "DOWN_CHUNK", 200_000)
    monkeypatch.setattr(st, "UP_CHUNK", 50_000)
    monkeypatch.setattr(st, "MAX_DOWN", 2_000_000)
    monkeypatch.setattr(st, "MAX_UP", 500_000)


def test_speedtest_measures_and_caps_data(small):
    seen = []
    r = asyncio.run(st.run_speedtest(transport=_transport(seen), duration=5.0))
    assert r["download_mbps"] > 0 and r["upload_mbps"] > 0 and r["ping_ms"] >= 0 and r["jitter_ms"] >= 0
    assert r["server"] == "Cloudflare SIN"
    # caps reached long before 5 s on a mock: data use is bounded (a stream may finish its current chunk)
    assert 2_000_000 <= r["download_bytes"] <= 2_000_000 + st.STREAMS * 200_000
    assert 500_000 <= r["upload_bytes"] <= 500_000 + st.STREAMS * 50_000
    pings = [s for s in seen if s[1] == "/__down" and s[2] == "0"]
    assert len(pings) == st.PING_COUNT
    assert {m for m, p, _ in seen if p == "/__up"} == {"POST"}


def test_speedtest_errors(small):
    with pytest.raises(st.SpeedtestError, match="tidak terjangkau"):
        asyncio.run(st.run_speedtest(transport=_transport([], fail_all=True), duration=0.2))
    with pytest.raises(st.SpeedtestError, match="HTTP 503"):
        asyncio.run(st.run_speedtest(transport=_transport([], down_status=503), duration=0.2))


def test_bot_internet_speedtest(monkeypatch):
    from tests.test_telegram_bot import FakeTelegram, NM, OWNER, Repo, sources
    from notifications import telegram_bot as tb
    tg, repo = FakeTelegram(), Repo()
    bot = tb.TelegramBot(repo, NM(httpx.MockTransport(tg.handler)), sources([]), poll_timeout=0)
    repo.set(tb.SETTINGS_KEY, {"enabled": True})
    calls = []

    async def fake():
        calls.append(1)
        await asyncio.sleep(0.02)
        return {"ping_ms": 14.2, "jitter_ms": 1.1, "download_mbps": 48.7, "upload_mbps": 19.3,
                "download_bytes": 60_000_000, "upload_bytes": 20_000_000, "server": "Cloudflare SIN",
                "seconds": 19.5, "ts": 1.0}
    bot.src.speedtest = fake

    async def go(*texts):
        for t in texts:
            tg.push(OWNER, t)
        await bot.cycle()
        if bot._speed_task:
            await bot._speed_task

    run = asyncio.run
    run(go("/internet speedtest"))
    texts = [b["text"] for b in tg.sent()]
    assert texts[0].startswith("⏳ Mengukur kecepatan internet") and "Download: 48.7 Mbps" in texts[1]
    assert "Upload: 19.3 Mbps" in texts[1] and "Ping: 14.2 ms" in texts[1] and "±80 MB" in texts[1]
    run(go("/speedtest"))                                           # alias; but within 2 minutes: refused
    assert "baru saja dijalankan" in tg.sent()[-1]["text"] and calls == [1]
    run(go("/internet"))                                            # plain /internet shows the last result
    assert "Speedtest terakhir: ⬇️ 48.7 Mbps" in tg.sent()[-1]["text"] and calls == [1]

    bot._speed_last = 0

    async def broken():
        raise st.SpeedtestError("speed.cloudflare.com tidak terjangkau: ConnectError")
    bot.src.speedtest = broken
    run(go("speedtest"))
    assert "Speedtest gagal: speed.cloudflare.com tidak terjangkau" in tg.sent()[-1]["text"]
