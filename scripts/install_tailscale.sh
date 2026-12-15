#!/usr/bin/env bash
# Tailscale for NEXUS remote access.
#
#   sudo scripts/install_tailscale.sh                 install the Tailscale package if missing (official script)
#   sudo scripts/install_tailscale.sh --userspace     run a SEPARATE, NEXUS-owned tailscaled as a systemd service
#                                                     (nexus-tailscaled.service, userspace networking, no root, no TUN)
#   options: --user NAME (service account, default nexus)  --hostname NAME (default nexus-server)
#            --yes  --dry-run
#
# Rules: the host's system tailscaled is never read, queried or modified (it may belong to another organisation).
# Login of the NEXUS instance always happens in the browser by the administrator.
# Nothing here changes the firewall, IP forwarding or routes.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC_USER=nexus; HOSTNAME_TS=nexus-server; USERSPACE=0; YES=0; DRY=0
UNIT=/etc/systemd/system/nexus-tailscaled.service
while [[ $# -gt 0 ]]; do
  case "$1" in
    --userspace) USERSPACE=1; shift ;;
    --user) SVC_USER="${2:?}"; shift 2 ;;
    --hostname) HOSTNAME_TS="${2:?}"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$HOSTNAME_TS" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "invalid --hostname" >&2; exit 2; }
info() { printf '    %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
run() { if [[ $DRY -eq 1 ]]; then printf '    would run: %s\n' "$*"; else "$@"; fi; }
confirm() { [[ $YES -eq 1 || $DRY -eq 1 ]] && return 0; local a; read -r -p "    $1 [y/N] " a; [[ "$a" =~ ^[Yy]$ ]]; }
[[ $DRY -eq 1 || $EUID -eq 0 ]] || die "run as root: sudo $0 (or --dry-run)"

state_of() {   # socket -> "BackendState|tailnet|dnsname|ips"
  tailscale --socket="$1" status --json 2>/dev/null | python3 -c '
import json, sys
try: d = json.load(sys.stdin)
except ValueError: print("unreachable|||"); sys.exit()
s = d.get("Self") or {}
print("|".join([d.get("BackendState", "?"), (d.get("CurrentTailnet") or {}).get("Name", ""), s.get("DNSName", "").rstrip("."),
                " ".join(s.get("TailscaleIPs") or [])]))' || echo "unreachable|||"
}

# ------------------------------------------------------------------ package
echo "[1] Tailscale package"
if command -v tailscale >/dev/null && command -v tailscaled >/dev/null; then
  info "installed: $(tailscale version | head -1)"
else
  info "not installed. The official installer adds Tailscale's APT repository and installs the package:"
  info "curl -fsSL https://tailscale.com/install.sh | sh"
  confirm "Download and run the official Tailscale installer now?" || die "not installed"
  if [[ $DRY -eq 1 ]]; then info "would run the official installer"
  else curl -fsSL https://tailscale.com/install.sh | sh; fi
fi

# ------------------------------------------------------------------ system instance: never used
# NEXUS works only with its own tailscaled. The host's system tailscaled (/run/tailscale) may belong to another
# organisation's tailnet: this script does not read, query or change it.
if [[ $USERSPACE -eq 0 ]]; then
  echo "[2] NEXUS uses only its own, separate tailscaled. Set it up with: sudo $0 --userspace"
  exit 0
fi

# ------------------------------------------------------------------ NEXUS userspace instance
echo "[3] NEXUS tailscaled (userspace, service user $SVC_USER)"
if ! id "$SVC_USER" >/dev/null 2>&1; then
  [[ $DRY -eq 1 ]] || die "service user $SVC_USER does not exist — run scripts/install.sh first"
  info "service user $SVC_USER does not exist yet (scripts/install.sh creates it)"
fi
DATA_DIR=$(cd "$DIR" && "$DIR/.venv/bin/python" -c 'from config import load_settings; print(load_settings().data_dir)')
STATE_DIR="$DATA_DIR/tailscale-user"; SOCK="$STATE_DIR/tailscaled.sock"
SVC_GROUP=$(id -gn "$SVC_USER" 2>/dev/null || echo "$SVC_USER")
if pgrep -f -- "--statedir=$STATE_DIR( |$)" >/dev/null && ! systemctl is-active --quiet nexus-tailscaled.service; then
  msg="a tailscaled started by hand is already using $STATE_DIR (pid $(pgrep -f -- "--statedir=$STATE_DIR" | head -1)); stop it first"
  if [[ $DRY -eq 1 ]]; then info "WARNING: $msg"; else die "$msg"; fi
fi
if [[ -d "$STATE_DIR" ]]; then
  info "existing state in $STATE_DIR is kept (node identity, login and 'tailscale serve' configuration)"
  run chown -R "$SVC_USER:$SVC_GROUP" "$STATE_DIR"
else
  run install -d -o "$SVC_USER" -g "$SVC_GROUP" -m 700 "$STATE_DIR"
fi
run chmod 700 "$STATE_DIR"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$SVC_USER|g" -e "s|@GROUP@|$SVC_GROUP|g" -e "s|@STATE_DIR@|$STATE_DIR|g" \
    -e "s|@TAILSCALED@|$(command -v tailscaled || echo /usr/sbin/tailscaled)|g" \
    "$DIR/scripts/systemd/nexus-tailscaled.service.in" > "$tmp"
if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then info "$UNIT is up to date"
else
  confirm "Install $UNIT, enable it at boot and start it?" || die "aborted"
  run install -m 644 "$tmp" "$UNIT"
fi
run systemctl daemon-reload
run systemctl enable --now nexus-tailscaled.service
[[ $DRY -eq 1 ]] && exit 0
for _ in $(seq 1 30); do [[ -S "$SOCK" ]] && break; sleep 1; done
[[ -S "$SOCK" ]] || die "tailscaled did not create $SOCK — journalctl -u nexus-tailscaled"
IFS='|' read -r st tn dns ips <<<"$(runuser -u "$SVC_USER" -- bash -c "$(declare -f state_of); state_of '$SOCK'")"
case "$st" in
  Running)
    info "logged in: ${dns:-?} (${ips:-?}), tailnet ${tn:-?}"
    serve=$(runuser -u "$SVC_USER" -- tailscale --socket="$SOCK" serve status 2>/dev/null || true)
    if grep -q "proxy http://127.77.0.1:" <<<"$serve"; then info "tailscale serve: $(grep -Eo 'https://[^ ]+' <<<"$serve" | head -1) -> NEXUS"
    else
      info "no HTTPS proxy to NEXUS yet. After enabling HTTPS certificates in the tailnet admin console run:"
      info "sudo -u $SVC_USER tailscale --socket=$SOCK serve --bg --https=443 http://127.77.0.1:8000"
    fi ;;
  *)
    info "state: $st — log in (prints a URL to open in your browser):"
    info "sudo -u $SVC_USER tailscale --socket=$SOCK up --hostname=$HOSTNAME_TS"
    info "then: sudo -u $SVC_USER tailscale --socket=$SOCK serve --bg --https=443 http://127.77.0.1:8000" ;;
esac
echo "Check any time with: sudo scripts/check_tailscale.sh"
