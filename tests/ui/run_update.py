"""Browser test of the one-click update banner (news page): warning, progress and thank-you.

Usage: .venv/bin/python tests/ui/run_update.py [--shots DIR]
Own server, port and browser profile; the update check and the update folder are replaced by fixtures, so nothing
touches git, PyPI, systemd or the live NEXUS installation."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import Browser, Server  # noqa: E402

from updates import checker  # noqa: E402

BANNER = "document.querySelector('.upd-banner-box') && document.querySelector('.upd-banner-box').innerText"
OLD, NEW = "a" * 40, "b" * 40


def fixture(update_dir: Path, *, status=None, available=True) -> None:
    checker.UPDATE_DIR = update_dir
    checker.code_status = lambda: {"branch": "main", "installed": OLD, "latest": NEW if available else OLD,
                                   "local_changes": False, "update_available": available, "error": None}
    checker.python_status = lambda: {"required_outdated": [{"name": "PyYAML", "installed": "6.0.5",
                                                           "latest": "6.0.9", "pinned": "6.0.5"}] if available else [],
                                     "other_outdated": 0, "error": None}
    if status is None:
        (update_dir / "status.json").unlink(missing_ok=True)
    else:
        (update_dir / "status.json").write_text(json.dumps(status), encoding="utf-8")


async def run_check() -> None:
    checker.start_check()
    for _ in range(200):
        if checker.check_result().get("state") == "done":
            return
        await asyncio.sleep(0.05)
    raise RuntimeError("check did not finish")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", type=Path, default=None)
    a = ap.parse_args()
    if a.shots:
        a.shots.mkdir(parents=True, exist_ok=True)
    ok = fail = 0

    def check(cond: bool, label: str, info: str = "") -> None:
        nonlocal ok, fail
        ok += bool(cond); fail += not cond
        print(f"{'PASS' if cond else 'FAIL'} {label}" + (f"  -> {info}" if not cond else ""), flush=True)

    update_dir = Path(tempfile.mkdtemp(prefix="nexus-upd-"))
    srv, b = Server(8131), Browser(9361)
    await srv.start()
    try:
        await b.start()
        await b.login(8131)
        orig_update_dir = checker.UPDATE_DIR

        # 1. update available: warning above the news, admin sees the button
        fixture(update_dir, available=True)
        await run_check()
        await b.open(f"{b.base}?{time.monotonic()}#/news")
        await b.until(f"!!({BANNER})")
        text = await b.js(f"return {BANNER}")
        check("Tools NEXUS butuh update" in (text or ""), "warning shown above news", str(text)[:120])
        check("Pasang pembaruan" in (text or ""), "admin sees update button")
        check("PyYAML" in (text or ""), "dependency listed with versions")
        if a.shots:
            await b.shot(a.shots / "1-peringatan.png")

        # 2. progress while the root worker runs
        fixture(update_dir, status={"state": "running", "percent": 45, "step": "install", "message": "",
                                    "updated_at": time.time(), "previous_commit": OLD, "new_commit": None})
        await b.open(f"{b.base}?{time.monotonic()}#/news")
        await b.until(f"!!({BANNER})")
        text = await b.js(f"return {BANNER}")
        check("45%" in (text or ""), "progress percentage shown", str(text)[:120])
        check("Tools NEXUS butuh update" not in (text or ""), "warning hidden while updating")
        if a.shots:
            await b.shot(a.shots / "2-progres.png")

        # 3. finished with a new version: warning gone, thank-you shown
        fixture(update_dir, status={"state": "done", "percent": 100, "step": "done", "message": "Pembaruan selesai",
                                    "updated_at": time.time(), "previous_commit": OLD, "new_commit": NEW})
        checker._check.clear()                     # the service restarted: no stale check result
        await b.open(f"{b.base}?{time.monotonic()}#/news")
        await b.until(f"!!({BANNER})")
        text = await b.js(f"return {BANNER}")
        check("Terima kasih sudah update tools saya, create by Dani" in (text or ""), "thank-you shown", str(text)[:120])
        check("Tools NEXUS butuh update" not in (text or ""), "warning gone after update")
        if a.shots:
            await b.shot(a.shots / "3-terima-kasih.png")

        # 4. nothing to do: no banner at all
        fixture(update_dir, status=None, available=False)
        checker._check.clear()
        await run_check()
        await b.open(f"{b.base}?{time.monotonic()}#/news")
        await b.until("!!document.querySelector('.tp-news, .news-foot, .panel')")
        text = await b.js(f"return {BANNER}")
        check(not text, "no banner when everything is current", str(text)[:120])

        checker.UPDATE_DIR = orig_update_dir
        check(not b.logs or all("favicon" in x for x in b.logs), "no browser console errors", "; ".join(b.logs)[:300])
    finally:
        await b.stop()
        await srv.stop()
    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
