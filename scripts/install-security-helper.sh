#!/usr/bin/env bash
# Installs the NEXUS server security helper (nexus-sec.service). Run once:  sudo scripts/install-security-helper.sh [--user NAME]
#   --user NAME   NEXUS service account allowed to use the helper (default: nexus; same as scripts/install.sh --user)
#
# What it does:  copies server_security/nexus_sec.py to /usr/local/lib/nexus-sec/ (owned by root, so the NEXUS account
#   cannot change the code that runs as root), installs /etc/systemd/system/nexus-sec.service, starts it and checks
#   every read operation through the socket.
# What it does NOT do: change sshd, UFW, Fail2ban, nftables, users or any other configuration. The helper only READS
#   (ss, journal, ufw/fail2ban status, sshd -T, file hashes) and answers a fixed list of questions.
# Undo: sudo scripts/uninstall-security-helper.sh
set -euo pipefail
umask 022
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC_USER=nexus
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) SVC_USER="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$SVC_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid --user name" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
id "$SVC_USER" >/dev/null 2>&1 || { echo "user '$SVC_USER' does not exist (install NEXUS first, or pass --user)" >&2; exit 1; }
SVC_GROUP=$(id -gn "$SVC_USER")
/usr/bin/python3 -I -c 'import asyncio, hashlib, json, socket' || { echo "/usr/bin/python3 is required" >&2; exit 1; }
for t in ss journalctl; do command -v "$t" >/dev/null || { echo "$t is required" >&2; exit 1; }; done
for t in ufw fail2ban-client sshd; do command -v "$t" >/dev/null || echo "note: $t is not installed; its panel stays empty"; done

echo "[1] helper code -> /usr/local/lib/nexus-sec/nexus_sec.py (root:root 0755)"
install -d -o root -g root -m 0755 /usr/local/lib/nexus-sec
install -o root -g root -m 0755 "$DIR/server_security/nexus_sec.py" /usr/local/lib/nexus-sec/nexus_sec.py
/usr/bin/python3 -I -m py_compile /usr/local/lib/nexus-sec/nexus_sec.py

echo "[2] systemd unit -> /etc/systemd/system/nexus-sec.service (socket for user $SVC_USER, group $SVC_GROUP)"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$SVC_USER|g" -e "s|@GROUP@|$SVC_GROUP|g" \
    "$DIR/scripts/systemd/nexus-sec.service.in" > "$tmp"
install -o root -g root -m 0644 "$tmp" /etc/systemd/system/nexus-sec.service
systemctl daemon-reload
systemctl enable nexus-sec.service
systemctl restart nexus-sec.service          # restart, so a re-run picks up new code or a changed --user

echo "[3] check (every read operation, inside the service sandbox)"
for _ in $(seq 1 20); do [[ -S /run/nexus-sec/nexus-sec.sock ]] && break; sleep 0.5; done
if [[ ! -S /run/nexus-sec/nexus-sec.sock ]]; then
  echo "helper did not start; see: journalctl -u nexus-sec -n 50" >&2; exit 1
fi
ls -ld /run/nexus-sec /run/nexus-sec/nexus-sec.sock
rc=0; /usr/bin/python3 -I /usr/local/lib/nexus-sec/nexus_sec.py --check --socket /run/nexus-sec/nexus-sec.sock || rc=$?
echo "sshd, UFW and Fail2ban were not changed: ssh=$(systemctl is-active ssh 2>/dev/null || true) ufw=$(systemctl is-active ufw 2>/dev/null || true) fail2ban=$(systemctl is-active fail2ban 2>/dev/null || true)"
if [[ $rc -ne 0 ]]; then
  echo "WARNING: some operations failed (listed above). NEXUS still works; those panels stay empty. Details: journalctl -u nexus-sec -n 50" >&2
fi
echo "OK: open NEXUS -> Keamanan Server (data appears within 30 seconds; hard refresh with Ctrl+Shift+R)."
