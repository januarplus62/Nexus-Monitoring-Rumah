#!/usr/bin/env bash
# Removes the NEXUS server security helper:  sudo scripts/uninstall-security-helper.sh
# NEXUS keeps working; the Keamanan Server page falls back to what the NEXUS account can read itself
# (status.json of /opt/nexus-security, ss without process names, /proc, /etc/passwd). Nothing else is changed.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
systemctl disable --now nexus-sec.service 2>/dev/null || true
rm -f /etc/systemd/system/nexus-sec.service
rm -rf /usr/local/lib/nexus-sec
systemctl daemon-reload
echo "nexus-sec removed."
