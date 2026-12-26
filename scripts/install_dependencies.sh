#!/usr/bin/env bash
# NEXUS system dependencies (Ubuntu).
#   scripts/install_dependencies.sh            check only (default, no root needed)
#   sudo scripts/install_dependencies.sh --install [--yes] [--with-optional]
# Installs only Ubuntu packages from the configured APT sources, after showing the list and asking.
# Never installs VPN software (Tailscale/ZeroTier/WireGuard/cloudflared), never changes firewall or routing.
set -euo pipefail

REQUIRED=(python3 python3-venv iproute2 iputils-ping curl ca-certificates)
RECOMMENDED=(ffmpeg iw network-manager arp-scan)   # CCTV live/probe, Wi-Fi, nmcli, MAC vendor database
OPTIONAL=(nmap sqlite3)                            # extra vendor database, database CLI for administrators
declare -A WHY=(
  [python3]="NEXUS runtime (Python >= 3.12)" [python3-venv]="isolated Python environment" [iproute2]="interfaces, routes, neighbour table (ip)"
  [iputils-ping]="ICMP reachability" [curl]="health check" [ca-certificates]="HTTPS to Telegram/ZeroTier/Cloudflare"
  [ffmpeg]="CCTV stream probe and live view" [iw]="Wi-Fi link details" [network-manager]="Wi-Fi scan (nmcli)"
  [arp-scan]="MAC vendor database (ieee-oui.txt)" [nmap]="second MAC vendor database" [sqlite3]="database CLI (optional)"
)
MODE=check; YES=0; OPT=0
for a in "$@"; do
  case "$a" in
    --install) MODE=install ;; --yes|-y) YES=1 ;; --with-optional) OPT=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }
missing=(); req_missing=()
check_group() {
  local label=$1; shift
  for p in "$@"; do
    if installed "$p"; then printf "  %-8s %-16s %s\n" "OK" "$p" "${WHY[$p]}"
    else printf "  %-8s %-16s %s\n" "MISSING" "$p" "${WHY[$p]} [$label]"; missing+=("$p")
      if [[ $label == required ]]; then req_missing+=("$p"); fi; fi
  done
}
echo "System packages:"
check_group required "${REQUIRED[@]}"
check_group recommended "${RECOMMENDED[@]}"
if [[ $OPT -eq 1 ]]; then check_group optional "${OPTIONAL[@]}"; fi

py_ok=0
if command -v python3 >/dev/null; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then py_ok=1
    echo "  OK       python $(python3 -c 'import platform; print(platform.python_version())')"
  else echo "  FAIL     python $(python3 -c 'import platform; print(platform.python_version())') is older than 3.12"; fi
fi

if [[ ${#missing[@]} -eq 0 ]]; then
  echo "All listed packages are installed."
  [[ $py_ok -eq 1 ]] && exit 0 || exit 1
fi
if [[ $MODE == check ]]; then
  echo; echo "Missing: ${missing[*]}"
  echo "Install with: sudo $0 --install$([[ $OPT -eq 1 ]] && echo ' --with-optional')"
  [[ ${#req_missing[@]} -eq 0 && $py_ok -eq 1 ]] && exit 0 || exit 1
fi
[[ $EUID -eq 0 ]] || { echo "installing packages needs root: sudo $0 --install" >&2; exit 1; }
echo; echo "Will run: apt-get update && apt-get install --no-install-recommends ${missing[*]}"
if [[ $YES -ne 1 ]]; then
  read -r -p "Proceed? [y/N] " ans
  [[ "$ans" =~ ^[Yy]$ ]] || { echo "Nothing installed."; exit 1; }
fi
WAIT_LOCK=(-o DPkg::Lock::Timeout=300)            # a new server is often still running its automatic updates
apt-get "${WAIT_LOCK[@]}" update
DEBIAN_FRONTEND=noninteractive apt-get "${WAIT_LOCK[@]}" install -y --no-install-recommends "${missing[@]}"
echo "Done."
