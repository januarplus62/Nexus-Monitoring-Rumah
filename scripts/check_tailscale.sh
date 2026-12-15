#!/usr/bin/env bash
# Read-only Tailscale check for NEXUS: its own userspace instance only (the system tailscaled is never queried).
#   scripts/check_tailscale.sh          (as root or the NEXUS service user to read the NEXUS instance socket)
# Prints PASS / WARNING / FAIL / NOT CONFIGURED per check; exit 1 if any FAIL. Changes nothing.
set -uo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fails=0
res() { printf '%-15s %-28s %s\n' "$1" "$2" "$3"; [[ "$1" == FAIL ]] && fails=$((fails + 1)); return 0; }

status_json() { timeout 10 tailscale --socket="$1" status --json 2>/dev/null; }
field() { python3 -c '
import json, sys
try: d = json.loads(sys.stdin.read())
except ValueError: sys.exit(1)
s = d.get("Self") or {}
out = {"state": d.get("BackendState", "?"), "tailnet": (d.get("CurrentTailnet") or {}).get("Name", ""),
       "dns": s.get("DNSName", "").rstrip("."), "ips": " ".join(s.get("TailscaleIPs") or []),
       "online": str(s.get("Online")), "peers": str(len(d.get("Peer") or {})),
       "health": "; ".join(d.get("Health") or [])}
print(out[sys.argv[1]])' "$1"; }

if ! command -v tailscale >/dev/null; then
  res "NOT CONFIGURED" "tailscale package" "not installed (sudo scripts/install_tailscale.sh)"; exit 0
fi
res PASS "tailscale package" "$(tailscale version | head -1)"

check_instance() {   # label socket expect_nexus
  local label=$1 sock=$2 nexus=$3 js st
  if [[ ! -S "$sock" ]]; then res "NOT CONFIGURED" "$label" "no socket $sock"; return; fi
  if [[ ! -w "$sock" ]]; then res WARNING "$label" "socket not accessible as $(id -un); run with sudo"; return; fi
  js=$(status_json "$sock") || { res FAIL "$label" "daemon not answering on $sock"; return; }
  st=$(field state <<<"$js")
  if [[ "$st" == Running ]]; then
    res PASS "$label" "$(field dns <<<"$js") $(field ips <<<"$js") · tailnet $(field tailnet <<<"$js") · $(field peers <<<"$js") peers"
  else
    res FAIL "$label" "state $st"; return
  fi
  local h; h=$(field health <<<"$js"); [[ -n "$h" ]] && res WARNING "$label health" "$h"
  [[ "$nexus" == 1 ]] || return 0
  local serve url hdr code
  serve=$(timeout 10 tailscale --socket="$sock" serve status 2>/dev/null)
  url=$(grep -Eo 'https://[^ ]+' <<<"$serve" | head -1)
  if [[ -z "$url" ]]; then res WARNING "tailscale serve" "no HTTPS proxy to NEXUS (see docs/TAILSCALE.md)"; return; fi
  res PASS "tailscale serve" "$url -> $(grep -Eo 'proxy [^ ]+' <<<"$serve" | head -1)"
  # the NEXUS instance runs in userspace mode: this host cannot reach its own tailnet name directly,
  # so the end-to-end test goes through the local proxy target
  target=$(grep -Eo 'proxy http://[^ ]+' <<<"$serve" | head -1 | cut -d' ' -f2)
  hdr=$(curl -s -m 5 -D - -o /dev/null "${target%/}/api/health" 2>/dev/null)
  code=$(awk 'NR==1 {print $2}' <<<"$hdr")
  if [[ "$code" == 200 ]] && grep -qi '^x-nexus-instance:' <<<"$hdr"; then res PASS "serve target" "${target%/}/api/health answers as NEXUS"
  else res FAIL "serve target" "${target%/}/api/health -> ${code:-no answer}"; fi
}

# only NEXUS's own instance is checked: the system tailscaled (/run/tailscale) is never queried
DATA_DIR=$(cd "$DIR" && "$DIR/.venv/bin/python" -c 'from config import load_settings; print(load_settings().data_dir)' 2>/dev/null)
if [[ -n "$DATA_DIR" ]]; then
  check_instance "NEXUS tailscaled" "$DATA_DIR/tailscale-user/tailscaled.sock" 1
  if command -v systemctl >/dev/null && systemctl cat nexus-tailscaled.service >/dev/null 2>&1; then
    s=$(systemctl is-active nexus-tailscaled.service); [[ "$s" == active ]] && res PASS "nexus-tailscaled.service" "$s" || res FAIL "nexus-tailscaled.service" "$s"
  elif [[ -S "$DATA_DIR/tailscale-user/tailscaled.sock" ]]; then
    res WARNING "nexus-tailscaled.service" "not installed: the instance was started by hand and stops at reboot (sudo scripts/install_tailscale.sh --userspace)"
  fi
fi
exit $(( fails > 0 ))
