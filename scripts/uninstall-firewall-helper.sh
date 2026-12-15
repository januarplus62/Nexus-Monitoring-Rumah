#!/usr/bin/env bash
# Removes the NEXUS firewall helper and its own nftables table (inet nexus_fw). UFW and other tables stay as they are.
#   sudo scripts/uninstall-firewall-helper.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
systemctl disable --now nexus-fw.service 2>/dev/null || true
if nft list table inet nexus_fw >/dev/null 2>&1; then nft delete table inet nexus_fw; echo "removed table inet nexus_fw"; fi
rm -f /etc/systemd/system/nexus-fw.service
systemctl daemon-reload
rm -rf /usr/local/lib/nexus-fw /var/lib/nexus-fw
echo "nexus-fw removed. UFW: $(systemctl is-active ufw 2>/dev/null || true)"
