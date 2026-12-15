"""Wi-Fi monitoring from the real wireless interface (iw, /proc/net/wireless,
NetworkManager/nmcli). Without a wireless adapter the status is NOT AVAILABLE;
no values are ever simulated.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path
from typing import Any

from core.commands import CommandError, CommandNotFound, run_command
from database.database import Database

log = logging.getLogger("nexus.wifi")

SYS_NET = Path("/sys/class/net")
PROC_WIRELESS = Path("/proc/net/wireless")
NOT_AVAILABLE = "NOT AVAILABLE"
WEAK_SIGNAL_DBM = -75


# ------------------------------------------------------------------ helpers

def wireless_interfaces(sys_net: Path = SYS_NET) -> list[str]:
    if not sys_net.is_dir():
        return []
    return sorted(p.name for p in sys_net.iterdir()
                  if (p / "wireless").exists() or (p / "phy80211").exists())


def freq_to_channel(freq_mhz: float | None) -> int | None:
    if not freq_mhz:
        return None
    f = int(round(freq_mhz))
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5150 <= f <= 5925:
        return (f - 5000) // 5
    if 5955 <= f <= 7115:  # 6 GHz
        return (f - 5950) // 5
    return None


def band(freq_mhz: float | None) -> str | None:
    if not freq_mhz:
        return None
    if freq_mhz < 3000:
        return "2.4 GHz"
    if freq_mhz < 5930:
        return "5 GHz"
    return "6 GHz"


def signal_to_quality(dbm: float | None) -> float | None:
    """Common Linux mapping: -100 dBm -> 0 %, -50 dBm or better -> 100 %."""
    if dbm is None:
        return None
    return float(max(0, min(100, 2 * (dbm + 100))))


def _num(pattern: str, text: str, cast=float):
    m = re.search(pattern, text, re.M)
    return cast(m.group(1)) if m else None


def parse_iw_link(text: str) -> dict[str, Any]:
    if text.strip().startswith("Not connected"):
        return {"connected": False}
    bssid = re.search(r"^Connected to ([0-9a-f:]{17})", text, re.M | re.I)
    ssid = re.search(r"^\s*SSID: (.*)$", text, re.M)
    return {
        "connected": bool(bssid),
        "bssid": bssid.group(1).lower() if bssid else None,
        "ssid": ssid.group(1) if ssid else None,
        "frequency_mhz": _num(r"^\s*freq: ([\d.]+)", text),
        "signal_dbm": _num(r"^\s*signal: (-?\d+)", text),
        "rx_bitrate": _num(r"^\s*rx bitrate: ([\d.]+) MBit/s", text),
        "tx_bitrate": _num(r"^\s*tx bitrate: ([\d.]+) MBit/s", text),
    }


def parse_iw_info(text: str) -> dict[str, Any]:
    ch = re.search(r"^\s*channel (\d+) \(([\d.]+) MHz\)(?:, width: (\d+) MHz)?", text, re.M)
    mode = re.search(r"^\s*type (\S+)", text, re.M)
    return {
        "channel": int(ch.group(1)) if ch else None,
        "frequency_mhz": float(ch.group(2)) if ch else None,
        "channel_width_mhz": int(ch.group(3)) if ch and ch.group(3) else None,
        "tx_power_dbm": _num(r"^\s*txpower ([\d.]+) dBm", text),
        "mode": mode.group(1) if mode else None,
    }


def parse_station_dump(text: str) -> dict[str, Any]:
    return {
        "signal_avg_dbm": _num(r"^\s*signal avg:\s*(-?\d+)", text),
        "tx_retries": _num(r"^\s*tx retries:\s*(\d+)", text, int),
        "tx_failed": _num(r"^\s*tx failed:\s*(\d+)", text, int),
        "beacon_loss": _num(r"^\s*beacon loss:\s*(\d+)", text, int),
        "connected_time_s": _num(r"^\s*connected time:\s*(\d+)", text, int),
        "expected_throughput_mbps": _num(r"^\s*expected throughput:\s*([\d.]+)Mbps", text),
        "inactive_ms": _num(r"^\s*inactive time:\s*(\d+)", text, int),
    }


def parse_proc_wireless(text: str) -> dict[str, dict[str, float]]:
    out = {}
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) >= 4:
            try:
                out[name.strip()] = {"link": float(f[1].rstrip(".")), "level": float(f[2].rstrip(".")),
                                     "noise": float(f[3].rstrip("."))}
            except ValueError:
                continue
    return out


def split_nmcli(line: str) -> list[str]:
    """Split one `nmcli -t -e yes` line on unescaped colons."""
    fields, cur, esc = [], [], False
    for ch in line:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            fields.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    fields.append("".join(cur))
    return fields


NMCLI_FIELDS = ("IN-USE", "SSID", "BSSID", "CHAN", "FREQ", "RATE", "SIGNAL", "SECURITY")


def parse_nmcli_wifi_list(text: str) -> list[dict[str, Any]]:
    nets = []
    for line in text.splitlines():
        if not line.strip():
            continue
        f = split_nmcli(line)
        if len(f) != len(NMCLI_FIELDS):
            continue
        d = dict(zip(NMCLI_FIELDS, f))
        freq = _num(r"(\d+)", d["FREQ"])
        nets.append({
            "in_use": d["IN-USE"].strip() == "*",
            "ssid": d["SSID"] or None,
            "bssid": d["BSSID"].lower() or None,
            "channel": int(d["CHAN"]) if d["CHAN"].isdigit() else None,
            "frequency_mhz": freq,
            "band": band(freq),
            "rate_mbps": _num(r"([\d.]+)", d["RATE"]),
            "signal_percent": int(d["SIGNAL"]) if d["SIGNAL"].isdigit() else None,
            "security": d["SECURITY"] or "open",
        })
    return nets


# ------------------------------------------------------------------ monitor

class WifiMonitor:
    name = "wifi_monitor"

    def __init__(self, db: Database, interval: float = 30.0) -> None:
        self.db = db
        self.interval = interval
        self.engine = None
        self.latest: dict[str, dict[str, Any]] = {}
        self._prev_status: dict[str, str] = {}
        self._prev_bssid: dict[str, str | None] = {}
        self._prev_weak: dict[str, bool] = {}

    async def start(self, engine) -> None:
        self.engine = engine
        if not engine.scheduler.has_job("wifi_monitor"):
            engine.scheduler.add_job("wifi_monitor", self.collect, self.interval, timeout=30)

    async def stop(self) -> None:
        self.engine = None

    async def _iw(self, iface: str, *cmd: str) -> str | None:
        try:
            return (await run_command("iw", "dev", iface, *cmd, timeout=5)).stdout
        except CommandNotFound:
            return None
        except CommandError as exc:
            log.debug("iw %s %s failed: %s", iface, cmd, exc)
            return None

    async def _nmcli_security(self, iface: str, bssid: str | None) -> tuple[str | None, str | None]:
        """Return (security, nm_connection) for the active BSS, if NetworkManager knows it."""
        try:
            res = await run_command("nmcli", "-t", "-e", "yes", "-f", ",".join(NMCLI_FIELDS), "dev", "wifi",
                                    "list", "ifname", iface, "--rescan", "no", timeout=8)
            conn = await run_command("nmcli", "-t", "-g", "GENERAL.CONNECTION", "dev", "show", iface, timeout=5)
        except CommandError:
            return None, None
        security = None
        for n in parse_nmcli_wifi_list(res.stdout):
            if n["in_use"] or (bssid and n["bssid"] == bssid):
                security = n["security"]
                break
        return security, conn.stdout.strip() or None

    async def sample_interface(self, iface: str) -> dict[str, Any]:
        now = time.time()
        link_txt, info_txt, sta_txt = await asyncio.gather(
            self._iw(iface, "link"), self._iw(iface, "info"), self._iw(iface, "station", "dump"))
        proc = {}
        try:
            proc = parse_proc_wireless(PROC_WIRELESS.read_text()).get(iface, {})
        except OSError:
            pass
        operstate = (SYS_NET / iface / "operstate").read_text().strip() if (SYS_NET / iface / "operstate").exists() else None

        sample: dict[str, Any] = {"interface": iface, "ts": now, "operstate": operstate,
                                  "source": [s for s, v in (("iw", link_txt), ("proc", proc)) if v]}
        if link_txt is None and not proc:
            sample.update(status="error", error="neither iw nor /proc/net/wireless returned data")
            return sample
        link = parse_iw_link(link_txt) if link_txt is not None else {"connected": bool(proc) and operstate == "up"}
        info = parse_iw_info(info_txt) if info_txt else {}
        sample.update(info)
        sample.update({k: v for k, v in link.items() if v is not None or k not in sample})
        if not link.get("connected"):
            sample["status"] = "disconnected"
            return sample
        sample["status"] = "connected"
        if sta_txt:
            sample.update(parse_station_dump(sta_txt))
        if sample.get("signal_dbm") is None and proc:
            sample["signal_dbm"] = proc["level"]
        # /proc/net/wireless link quality is on a 0..70 scale for most drivers
        sample["link_quality"] = round(proc["link"] / 70 * 100, 1) if proc.get("link") else signal_to_quality(sample.get("signal_dbm"))
        sample["channel"] = sample.get("channel") or freq_to_channel(sample.get("frequency_mhz"))
        sample["band"] = band(sample.get("frequency_mhz"))
        sample["security"], sample["connection"] = await self._nmcli_security(iface, sample.get("bssid"))
        return sample

    async def collect(self) -> dict[str, Any]:
        ifaces = wireless_interfaces()
        if not ifaces:
            self.latest = {}
            result = {"status": NOT_AVAILABLE, "reason": "no wireless adapter detected", "interfaces": []}
            return result
        samples = await asyncio.gather(*(self.sample_interface(i) for i in ifaces))
        await asyncio.to_thread(self._store, samples)
        for s in samples:
            await self._events(s)
            self.latest[s["interface"]] = s
        for gone in set(self.latest) - set(ifaces):
            self.latest.pop(gone, None)
        return self.status()

    def _store(self, samples: list[dict[str, Any]]) -> None:
        with self.db.transaction() as conn:
            for s in samples:
                conn.execute(
                    "INSERT INTO wifi_history(ts, interface, status, ssid, bssid, signal_dbm, link_quality,"
                    " frequency_mhz, channel, rx_bitrate, tx_bitrate) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (s["ts"], s["interface"], s["status"], s.get("ssid"), s.get("bssid"), s.get("signal_dbm"),
                     s.get("link_quality"), s.get("frequency_mhz"), s.get("channel"), s.get("rx_bitrate"),
                     s.get("tx_bitrate")))

    async def _events(self, s: dict[str, Any]) -> None:
        if not self.engine:
            return
        iface, status = s["interface"], s["status"]
        prev = self._prev_status.get(iface)
        if prev is not None and prev != status and status in ("connected", "disconnected"):
            await self.engine.events.publish(f"wifi.{status}", {"interface": iface, "ssid": s.get("ssid")})
        prev_bssid = self._prev_bssid.get(iface)
        if status == "connected" and prev_bssid and s.get("bssid") and s["bssid"] != prev_bssid:
            await self.engine.events.publish("wifi.roamed", {"interface": iface, "from": prev_bssid, "to": s["bssid"]})
        sig = s.get("signal_dbm")
        weak = status == "connected" and sig is not None and sig < WEAK_SIGNAL_DBM
        if weak != self._prev_weak.get(iface, False):  # publish on threshold crossing only
            topic = "wifi.signal_weak" if weak else "wifi.signal_ok"
            await self.engine.events.publish(topic, {"interface": iface, "signal_dbm": sig,
                                                     "threshold_dbm": WEAK_SIGNAL_DBM})
        self._prev_weak[iface] = weak
        self._prev_status[iface] = status
        if s.get("bssid"):
            self._prev_bssid[iface] = s["bssid"]
        await self.engine.events.publish("wifi.sample", s)

    def status(self) -> dict[str, Any]:
        ifaces = wireless_interfaces()
        if not ifaces:
            return {"status": NOT_AVAILABLE, "reason": "no wireless adapter detected", "interfaces": []}
        return {"status": "AVAILABLE", "interfaces": [self.latest.get(i, {"interface": i, "status": "pending"})
                                                      for i in ifaces]}

    def history(self, interface: str, since: float, bucket: int = 0) -> list[dict[str, Any]]:
        if bucket <= 0:
            return self.db.query("SELECT ts, status, ssid, bssid, signal_dbm, link_quality, frequency_mhz, channel,"
                                 " rx_bitrate, tx_bitrate FROM wifi_history WHERE interface = ? AND ts >= ?"
                                 " ORDER BY ts", (interface, since))
        return self.db.query(
            "SELECT CAST(ts / :b AS INTEGER) * :b AS ts, ROUND(AVG(signal_dbm), 1) AS signal_dbm,"
            " MIN(signal_dbm) AS signal_min, ROUND(AVG(link_quality), 1) AS link_quality,"
            " ROUND(AVG(rx_bitrate), 1) AS rx_bitrate, ROUND(AVG(tx_bitrate), 1) AS tx_bitrate,"
            " SUM(status = 'connected') * 100.0 / COUNT(*) AS connected_percent, COUNT(*) AS samples"
            " FROM wifi_history WHERE interface = :i AND ts >= :s GROUP BY CAST(ts / :b AS INTEGER) ORDER BY ts",
            {"b": bucket, "i": interface, "s": since})

    async def nearby_networks(self, rescan: bool = False) -> dict[str, Any]:
        ifaces = wireless_interfaces()
        if not ifaces:
            return {"status": NOT_AVAILABLE, "reason": "no wireless adapter detected", "networks": []}
        try:
            res = await run_command("nmcli", "-t", "-e", "yes", "-f", ",".join(NMCLI_FIELDS), "dev", "wifi", "list",
                                    "--rescan", "yes" if rescan else "no", timeout=30)
        except CommandNotFound:
            return {"status": NOT_AVAILABLE, "reason": "nmcli (NetworkManager) not installed", "networks": []}
        except CommandError as exc:
            return {"status": "ERROR", "reason": str(exc), "networks": []}
        nets = sorted(parse_nmcli_wifi_list(res.stdout), key=lambda n: -(n["signal_percent"] or 0))
        return {"status": "AVAILABLE", "rescanned": rescan, "networks": nets}
