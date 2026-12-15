#!/usr/bin/env bash
# NEXUS health check: is the service running and does the HTTP API answer as NEXUS?
#   scripts/health_check.sh [--wait SECONDS] [--quiet] [--url URL]
# Exit 0 = healthy, 1 = unhealthy, 2 = usage error. Read-only; needs no root.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WAIT=0; QUIET=0; URL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wait) WAIT="${2:?}"; shift 2 ;;
    --quiet) QUIET=1; shift ;;
    --url) URL="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$WAIT" =~ ^[0-9]+$ ]] || { echo "--wait needs a number of seconds" >&2; exit 2; }
say() { [[ $QUIET -eq 1 ]] || echo "$@"; }

if [[ -z "$URL" ]]; then
  # host/port exactly as NEXUS reads them (config/nexus.yaml + NEXUS_* environment)
  read -r HOST PORT < <(cd "$DIR" && "$DIR/.venv/bin/python" -c \
    'from config import load_settings; s = load_settings(); print(s.host, s.port)')
  case "$HOST" in 0.0.0.0|""|"*") HOST=127.0.0.1 ;; "::") HOST="[::1]" ;; *:*) HOST="[$HOST]" ;; esac
  URL="http://$HOST:$PORT/api/health"
fi

deadline=$(( $(date +%s) + WAIT ))
while :; do
  headers=$(curl -s -m 5 -D - -o /dev/null "$URL" 2>/dev/null || true)
  code=$(awk 'NR==1 {print $2}' <<<"$headers")
  if [[ "$code" == "200" ]] && grep -qi '^x-nexus-instance:' <<<"$headers"; then
    say "OK   NEXUS API answers at $URL"
    break
  fi
  if (( $(date +%s) >= deadline )); then
    if [[ -n "$code" ]]; then say "FAIL $URL answered HTTP $code but not as NEXUS (no X-Nexus-Instance header)"
    else say "FAIL no answer from $URL"; fi
    exit 1
  fi
  sleep 2
done

if command -v systemctl >/dev/null && systemctl list-unit-files nexus.service >/dev/null 2>&1 \
   && systemctl cat nexus.service >/dev/null 2>&1; then
  state=$(systemctl is-active nexus.service || true)
  [[ "$state" == "active" || "$state" == "activating" ]] && say "OK   nexus.service is $state" \
    || say "WARN nexus.service is $state (the API above is served by another process)"
fi
exit 0
