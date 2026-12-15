"""Rule-based device classification from real observations (vendor, open
ports, MAC type, role). Each result carries the reason it was chosen; a manual
category set by an administrator is never overwritten (see device_manager).
"""
from __future__ import annotations

from dataclasses import dataclass

CAMERA_VENDORS = ("hikvision", "dahua", "tiandy", "uniview", "zhejiang uniview", "ezviz", "reolink",
                  "axis communications", "hanwha", "samsung techwin", "vivotek", "xiongmai", "hangzhou",
                  "milesight", "imou", "amcrest", "foscam", "mobotix", "bosch security", "honeywell security",
                  "tvt", "shenzhen tvt", "jovision", "provision-isr", "avtech", "geovision")
PRINTER_VENDORS = ("epson", "seiko epson", "canon", "brother", "kyocera", "lexmark", "ricoh", "xerox",
                   "konica", "sharp", "fuji xerox", "fujifilm business")
NETWORK_VENDORS = ("cisco", "mikrotik", "routerboard", "ubiquiti", "juniper", "aruba", "ruckus",
                   "netgear", "d-link", "tp-link", "zte", "huawei technologies", "fiberhome", "tenda",
                   "zyxel", "mercusys", "totolink", "ruijie")
SWITCH_VENDORS = ("cisco", "juniper", "aruba", "hp enterprise", "hewlett packard enterprise", "extreme networks")
PHONE_VENDORS = ("apple", "samsung electronics", "xiaomi", "oppo", "vivo", "realme", "oneplus",
                 "huawei device", "honor device", "motorola mobility", "infinix", "transsion", "tecno",
                 "google", "nokia")
LAPTOP_VENDORS = ("intel corporate", "liteon", "lite-on", "azurewave", "hon hai", "foxconn", "chicony",
                  "compal", "quanta", "wistron", "realtek semiconductor")
PC_VENDORS = ("asustek", "giga-byte", "gigabyte", "micro-star", "msi", "dell", "lenovo", "hewlett packard",
              "hp inc", "acer")

PORT_RTSP = {554, 8554}
CAMERA_PORTS = {37777, 34567, 8000}          # Dahua SDK, Xiongmai, Hikvision SDK
PRINTER_PORTS = {9100, 515, 631}
WINDOWS_PORTS = {135, 139, 445, 3389}
IOS_PORTS = {62078}


@dataclass(frozen=True)
class Classification:
    category: str
    reason: str


def _has(vendor: str, names: tuple[str, ...]) -> bool:
    return any(n in vendor for n in names)


def classify(*, vendor: str | None, open_ports: list[int] | None, mac_random: bool,
             is_gateway: bool = False, is_self: bool = False, ttl: int | None = None) -> Classification:
    v = (vendor or "").lower()
    ports = set(open_ports or [])

    if is_self:
        return Classification("Server", "this NEXUS server")
    if is_gateway:
        return Classification("Router", "default gateway")
    if v and _has(v, CAMERA_VENDORS):
        return Classification("CCTV", f"camera vendor: {vendor}")
    if ports & PORT_RTSP:
        return Classification("IP Camera", f"RTSP port open: {sorted(ports & PORT_RTSP)}")
    if ports & CAMERA_PORTS and 80 in ports and not ports & WINDOWS_PORTS:
        return Classification("IP Camera", f"camera SDK port open: {sorted(ports & CAMERA_PORTS)}")
    if (v and _has(v, PRINTER_VENDORS)) or ports & {9100, 515}:
        return Classification("Printer", f"printer vendor/port ({vendor or sorted(ports & PRINTER_PORTS)})")
    if ports & IOS_PORTS:
        return Classification("Smartphone", "iOS sync port 62078 open")
    if v and _has(v, SWITCH_VENDORS) and not ports & {53}:
        return Classification("Switch", f"switching vendor: {vendor}")
    if v and _has(v, NETWORK_VENDORS):
        return Classification("Router", f"network equipment vendor: {vendor}")
    if ports & {3389} or (ports & WINDOWS_PORTS and ttl is not None and 64 < ttl <= 128):
        return Classification("Desktop", f"Windows services open: {sorted(ports & WINDOWS_PORTS)}")
    if ports & {22} and not mac_random and (ttl is None or ttl <= 64) and ports & {80, 443, 3306, 5432, 8080}:
        return Classification("Server", "SSH plus server ports open")
    if v and _has(v, PHONE_VENDORS):
        return Classification("Smartphone", f"mobile vendor: {vendor}")
    if mac_random:
        return Classification("Smartphone", "randomized (private) MAC, typical of phones; verify manually")
    if v and _has(v, LAPTOP_VENDORS):
        return Classification("Laptop", f"wireless/laptop chipset vendor: {vendor}")
    if v and _has(v, PC_VENDORS):
        return Classification("Desktop", f"PC vendor: {vendor}")
    return Classification("Unknown Device", "no identifying vendor or ports")
