import asyncio
import time

import pytest

from database.database import Database
from monitoring import wifi_monitor as wm
from monitoring.wifi_monitor import (NOT_AVAILABLE, WifiMonitor, band, freq_to_channel, parse_iw_info, parse_iw_link,
                                     parse_nmcli_wifi_list, parse_proc_wireless, parse_station_dump,
                                     signal_to_quality, split_nmcli, wireless_interfaces)

IW_LINK = """Connected to 02:11:22:33:44:ca (on wlan0)
\tSSID: Kantor Utama 1
\tfreq: 2437.0
\tRX: 2551265617 bytes (37130802 packets)
\tsignal: -27 dBm
\trx bitrate: 65.0 MBit/s MCS 7
\ttx bitrate: 72.2 MBit/s MCS 7 short GI
"""
IW_INFO = """Interface wlan0
\tifindex 3
\ttype managed
\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
\ttxpower 20.00 dBm
"""
STATION = """Station 02:11:22:33:44:ca (on wlan0)
\ttx retries:\t490998
\ttx failed:\t3
\tbeacon loss:\t1
\tsignal avg:\t-26 [-26] dBm
\texpected throughput:\t32.134Mbps
\tconnected time:\t14121 seconds
"""
PROC = """Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
 wlan0: 0000   56.  -54.  -256        0      0      0      0 197928        0
"""


def test_parse_iw_link_and_info():
    link = parse_iw_link(IW_LINK)
    assert link == {"connected": True, "bssid": "02:11:22:33:44:ca", "ssid": "Kantor Utama 1",
                    "frequency_mhz": 2437.0, "signal_dbm": -27.0, "rx_bitrate": 65.0, "tx_bitrate": 72.2}
    assert parse_iw_link("Not connected.\n") == {"connected": False}
    info = parse_iw_info(IW_INFO)
    assert info["channel"] == 6 and info["channel_width_mhz"] == 20 and info["tx_power_dbm"] == 20.0
    assert info["mode"] == "managed"


def test_parse_station_and_proc():
    st = parse_station_dump(STATION)
    assert st["tx_retries"] == 490998 and st["tx_failed"] == 3 and st["signal_avg_dbm"] == -26
    assert st["connected_time_s"] == 14121 and st["expected_throughput_mbps"] == 32.134
    assert parse_proc_wireless(PROC) == {"wlan0": {"link": 56.0, "level": -54.0, "noise": -256.0}}


def test_nmcli_escaping():
    assert split_nmcli(r"*:My\:Net:02\:11\:22\:33\:44\:CA:6") == ["*", "My:Net", "02:11:22:33:44:CA", "6"]
    nets = parse_nmcli_wifi_list("*:Kantor:02\\:11\\:22\\:33\\:44\\:CA:6:2437 MHz:130 Mbit/s:93:WPA1 WPA2\n"
                                 " ::AA\\:BB\\:CC\\:DD\\:EE\\:FF:36:5180 MHz:540 Mbit/s:40:\n")
    assert nets[0]["in_use"] and nets[0]["ssid"] == "Kantor" and nets[0]["bssid"] == "02:11:22:33:44:ca"
    assert nets[0]["band"] == "2.4 GHz" and nets[0]["signal_percent"] == 93
    assert nets[1]["ssid"] is None and nets[1]["security"] == "open" and nets[1]["band"] == "5 GHz"


@pytest.mark.parametrize("freq,ch", [(2412, 1), (2437, 6), (2484, 14), (5180, 36), (5745, 149), (5975, 5), (900, None)])
def test_freq_to_channel(freq, ch):
    assert freq_to_channel(freq) == ch


def test_quality_and_band():
    assert signal_to_quality(-50) == 100 and signal_to_quality(-75) == 50 and signal_to_quality(-110) == 0
    assert signal_to_quality(None) is None
    assert band(2437) == "2.4 GHz" and band(5500) == "5 GHz" and band(6115) == "6 GHz"


def test_not_available_without_adapter(tmp_path, monkeypatch):
    sysnet = tmp_path / "net"
    (sysnet / "eth0").mkdir(parents=True)
    monkeypatch.setattr(wm, "SYS_NET", sysnet)
    assert wireless_interfaces(sysnet) == []
    monkeypatch.setattr(wm, "wireless_interfaces", lambda sys_net=sysnet: [])
    db = Database(tmp_path / "n.db")
    db.migrate()
    mon = WifiMonitor(db)
    res = asyncio.run(mon.collect())
    assert res["status"] == NOT_AVAILABLE and res["interfaces"] == []
    assert asyncio.run(mon.nearby_networks())["status"] == NOT_AVAILABLE
    assert db.query("SELECT COUNT(*) n FROM wifi_history")[0]["n"] == 0     # nothing invented


def test_collect_stores_history_and_events(tmp_path, monkeypatch):
    db = Database(tmp_path / "n.db")
    db.migrate()
    mon = WifiMonitor(db)
    signals = iter([-60, -80, -82, -60])
    states = iter(["connected", "connected", "disconnected", "connected"])

    async def fake_sample(iface):
        st = next(states)
        sig = next(signals)
        s = {"interface": iface, "ts": time.time(), "status": st}
        if st == "connected":
            s.update(ssid="Net", bssid="aa:bb:cc:dd:ee:01", signal_dbm=sig, link_quality=signal_to_quality(sig))
        return s

    monkeypatch.setattr(wm, "wireless_interfaces", lambda sys_net=None: ["wlan0"])
    monkeypatch.setattr(mon, "sample_interface", fake_sample)

    published = []

    class Ev:
        async def publish(self, topic, payload):
            published.append(topic)

    class Eng:
        events = Ev()

    mon.engine = Eng()
    for _ in range(4):
        asyncio.run(mon.collect())
    topics = [t for t in published if t != "wifi.sample"]
    assert topics == ["wifi.signal_weak", "wifi.disconnected", "wifi.signal_ok", "wifi.connected"]
    assert len(mon.history("wlan0", 0)) == 4
    agg = mon.history("wlan0", 0, bucket=3600)
    assert agg[0]["samples"] == 4 and agg[0]["connected_percent"] == 75.0


def test_real_adapter_if_present():
    """Runs against the real hardware: data must be real or the interface absent."""
    ifaces = wireless_interfaces()
    if not ifaces:
        pytest.skip("no wireless adapter on this host")
    db_dir = __import__("tempfile").mkdtemp()
    db = Database(__import__("pathlib").Path(db_dir) / "n.db")
    db.migrate()
    s = asyncio.run(WifiMonitor(db).sample_interface(ifaces[0]))
    assert s["status"] in ("connected", "disconnected")
    if s["status"] == "connected":
        assert s["ssid"] and s["bssid"] and -100 < s["signal_dbm"] < 0 and s["channel"]
