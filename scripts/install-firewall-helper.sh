#!/usr/bin/env bash
# Installs the NEXUS firewall helper (nexus-fw.service). Run once:  sudo scripts/install-firewall-helper.sh
#
# What it does:  copies firewall/fw_daemon.py to /usr/local/lib/nexus-fw/ (owned by root, so the NEXUS account
#   cannot change the code that runs as root), installs /etc/systemd/system/nexus-fw.service and starts it.
# What it does NOT do: touch UFW, other nftables tables, SSH, routing or IP forwarding. No rule is active after
#   installation; rules only take effect when an administrator applies and confirms them in the NEXUS dashboard.
# Undo: sudo scripts/uninstall-firewall-helper.sh
set -euo pipefail
umask 022
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
command -v nft >/dev/null || { echo "nft (nftables) is not installed: sudo apt install nftables" >&2; exit 1; }
id nexus >/dev/null 2>&1 || { echo "user 'nexus' does not exist (install NEXUS first)" >&2; exit 1; }
/usr/bin/python3 -I -c 'import asyncio, ipaddress, json' || { echo "/usr/bin/python3 is required" >&2; exit 1; }

echo "[1] helper code -> /usr/local/lib/nexus-fw/fw_daemon.py (root:root 0755)"
install -d -o root -g root -m 0755 /usr/local/lib/nexus-fw
install -o root -g root -m 0755 "$DIR/firewall/fw_daemon.py" /usr/local/lib/nexus-fw/fw_daemon.py
/usr/bin/python3 -I -m py_compile /usr/local/lib/nexus-fw/fw_daemon.py

echo "[2] systemd unit -> /etc/systemd/system/nexus-fw.service"
install -o root -g root -m 0644 "$DIR/scripts/systemd/nexus-fw.service" /etc/systemd/system/nexus-fw.service
systemctl daemon-reload
systemctl enable --now nexus-fw.service

echo "[3] check"
for _ in $(seq 1 20); do [[ -S /run/nexus-fw/nexus-fw.sock ]] && break; sleep 0.5; done
if [[ -S /run/nexus-fw/nexus-fw.sock ]]; then
  ls -ld /run/nexus-fw /run/nexus-fw/nexus-fw.sock
  systemctl --no-pager --lines=5 status nexus-fw.service | sed -n '1,8p'
  echo "OK: helper running. UFW status unchanged: $(systemctl is-active ufw 2>/dev/null || true)"
  echo "Open NEXUS -> Firewall Management (hard refresh with Ctrl+Shift+R)."
else
  echo "helper did not start; see: journalctl -u nexus-fw -n 50" >&2; exit 1
fi
