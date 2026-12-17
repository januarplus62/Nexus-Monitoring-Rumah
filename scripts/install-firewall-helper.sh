#!/usr/bin/env bash
# Installs the NEXUS firewall helper (nexus-fw.service). Run once:  sudo scripts/install-firewall-helper.sh [--user NAME]
#   --user NAME   NEXUS service account allowed to use the helper (default: nexus; same as scripts/install.sh --user)
#
# What it does:  copies firewall/fw_daemon.py to /usr/local/lib/nexus-fw/ (owned by root, so the NEXUS account
#   cannot change the code that runs as root), installs /etc/systemd/system/nexus-fw.service and starts it.
# What it does NOT do: touch UFW, other nftables tables, SSH, routing or IP forwarding. No rule is active after
#   installation; rules only take effect when an administrator applies and confirms them in the NEXUS dashboard.
# Undo: sudo scripts/uninstall-firewall-helper.sh
set -euo pipefail
umask 022
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC_USER=nexus
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) SVC_USER="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$SVC_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid --user name" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
command -v nft >/dev/null || { echo "nft (nftables) is not installed: sudo apt install nftables" >&2; exit 1; }
id "$SVC_USER" >/dev/null 2>&1 || { echo "user '$SVC_USER' does not exist (install NEXUS first, or pass --user)" >&2; exit 1; }
SVC_GROUP=$(id -gn "$SVC_USER")
/usr/bin/python3 -I -c 'import asyncio, ipaddress, json' || { echo "/usr/bin/python3 is required" >&2; exit 1; }

echo "[1] helper code -> /usr/local/lib/nexus-fw/fw_daemon.py (root:root 0755)"
install -d -o root -g root -m 0755 /usr/local/lib/nexus-fw
install -o root -g root -m 0755 "$DIR/firewall/fw_daemon.py" /usr/local/lib/nexus-fw/fw_daemon.py
/usr/bin/python3 -I -m py_compile /usr/local/lib/nexus-fw/fw_daemon.py

echo "[2] systemd unit -> /etc/systemd/system/nexus-fw.service (socket for user $SVC_USER, group $SVC_GROUP)"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$SVC_USER|g" -e "s|@GROUP@|$SVC_GROUP|g" \
    "$DIR/scripts/systemd/nexus-fw.service.in" > "$tmp"
install -o root -g root -m 0644 "$tmp" /etc/systemd/system/nexus-fw.service
systemctl daemon-reload
systemctl enable nexus-fw.service
systemctl restart nexus-fw.service          # restart, so a re-run picks up new code or a changed --user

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
