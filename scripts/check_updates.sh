#!/usr/bin/env bash
# NEXUS update & integrity check (only NEXUS: this directory, its .venv, its Ubuntu packages, its services).
#   scripts/check_updates.sh [--offline] [--with-tests] [--output FILE] [--strict] [--no-color]
#     --offline      no internet: skip latest-version and vulnerability lookups
#     --with-tests   also run the pytest suite (takes a few minutes)
#     --output FILE  also write the report (plain text) to FILE
#     --strict       exit 1 on updates/warnings too, not only on FAIL
# Read-only: installs, upgrades and restarts nothing; needs no root. Update commands are only printed.
# Online lookups: PyPI, OSV.dev (names + versions of the Python packages), npm registry (Leaflet), git remote.
# Exit 0 = no FAIL, 1 = FAIL found (or any finding with --strict), 2 = usage error.
set -uo pipefail          # no -e: a failed check is a result to report, not a reason to stop

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OFFLINE=0; TESTS=0; OUTPUT=""; STRICT=0; COLOR=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) OFFLINE=1; shift ;;
    --with-tests) TESTS=1; shift ;;
    --output) [[ -n "${2:-}" ]] || { echo "--output needs a file" >&2; exit 2; }; OUTPUT="$2"; shift 2 ;;
    --strict) STRICT=1; shift ;;
    --no-color) COLOR=0; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -t 1 && -z "${NO_COLOR:-}" ]] || COLOR=0
if [[ -n "$OUTPUT" ]]; then : > "$OUTPUT" || { echo "cannot write $OUTPUT" >&2; exit 2; }; OUTPUT=$(realpath "$OUTPUT"); fi
cd "$DIR" || exit 2
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 GIT_TERMINAL_PROMPT=0
TMP=$(mktemp -d) || exit 2
TEST_TMP=""
trap 'rm -rf "$TMP" ${TEST_TMP:+"$TEST_TMP"}' EXIT
head -c 1048576 /dev/zero >"$TMP/probe" 2>/dev/null || { echo "temporary directory $TMP is full or over quota; free space or set TMPDIR" >&2; exit 2; }
rm -f "$TMP/probe"
PY="$DIR/.venv/bin/python"

# ------------------------------------------------------------------ output
declare -A COUNT=([OK]=0 [UPDATE]=0 [WARN]=0 [FAIL]=0 [SKIP]=0)
declare -A PAINT=([OK]=32 [UPDATE]=36 [WARN]=33 [FAIL]=31 [SKIP]=90)
FINDINGS=(); ACTIONS=()
emit() {           # plain text to the file, optional colour to the terminal
  printf '%s\n' "$1"
  [[ -z "$OUTPUT" ]] || printf '%s\n' "${2:-$1}" >> "$OUTPUT"
}
section() { emit ""; emit "== $* =="; }
result() {         # result STATUS NAME DETAIL
  local plain tag
  COUNT[$1]=$(( COUNT[$1] + 1 ))
  printf -v plain '  %-7s %-37s %s' "$1" "$2" "$3"
  printf -v tag '%-7s' "$1"
  if [[ $COLOR -eq 1 ]]; then emit "  "$'\e['"${PAINT[$1]}m$tag"$'\e[0m'"${plain:9}" "$plain"; else emit "$plain"; fi
  case "$1" in FAIL|WARN|UPDATE) FINDINGS+=("$plain") ;; esac
}
action() {         # suggested command, once
  local a
  for a in "${ACTIONS[@]+"${ACTIONS[@]}"}"; do [[ "$a" == "$1" ]] && return; done
  ACTIONS+=("$1")
}
first_line() { head -n 1 "$1" | cut -c1-160; }

emit "NEXUS update check - $(date '+%Y-%m-%d %H:%M:%S %Z') - $DIR"

# ------------------------------------------------------------------ 1. scripts & source
section "1. Scripts and source code"
shopt -s nullglob
for f in scripts/*.sh; do
  if ! bash -n "$f" 2>"$TMP/err"; then result FAIL "$f" "syntax error: $(first_line "$TMP/err")"
  elif [[ ! -x "$f" ]]; then result WARN "$f" "syntax OK but not executable"; action "chmod +x $DIR/$f"
  else result OK "$f" "bash syntax valid, executable"; fi
done
if command -v shellcheck >/dev/null; then
  if shellcheck -S warning scripts/*.sh >"$TMP/sc" 2>&1; then result OK shellcheck "no warnings"
  else result WARN shellcheck "$(grep -c '^In ' "$TMP/sc") finding(s); run: shellcheck -S warning scripts/*.sh"; fi
else result SKIP shellcheck "not installed (optional lint; syntax was checked with bash -n)"; fi

HAVE_VENV=0
if "$PY" -c '' 2>/dev/null; then HAVE_VENV=1; else
  result FAIL ".venv" "virtual environment missing or broken"; action "sudo $DIR/scripts/install.sh"
fi
if [[ $HAVE_VENV -eq 1 ]]; then
  if "$PY" - >"$TMP/out" 2>"$TMP/err" <<'PYEOF'
import pathlib, sys
skip = {".venv", "data", "logs", ".git", "backups", "__pycache__"}
n = bad = 0
def walk(d):
    for p in sorted(d.iterdir()):
        if p.name in skip: continue
        if p.is_dir(): yield from walk(p)
        elif p.suffix == ".py": yield p
for p in walk(pathlib.Path(".")):
    n += 1
    try: compile(p.read_bytes(), str(p), "exec")
    except (SyntaxError, ValueError) as e: bad += 1; print(f"{p}: {e}", file=sys.stderr)
print(n); sys.exit(bool(bad))
PYEOF
  then result OK "Python source" "$(<"$TMP/out") files compile"
  else result FAIL "Python source" "$(first_line "$TMP/err")"; fi
  if "$PY" -c 'from config import load_settings; load_settings()' 2>"$TMP/err"; then
    result OK "config/nexus.yaml" "valid"
  else result FAIL "config/nexus.yaml" "$(tail -n 1 "$TMP/err" | cut -c1-160)"; fi
fi
want=$(sed -n 's/^MODEL_SHA256 = "\([0-9a-f]*\)".*/\1/p' cameras/person_detector.py)
have=$(sha256sum models/yolox_tiny.onnx 2>/dev/null | cut -d' ' -f1)
if [[ -z "$have" ]]; then result WARN "models/yolox_tiny.onnx" "missing: person detection unavailable"
elif [[ "$want" == "$have" ]]; then result OK "models/yolox_tiny.onnx" "checksum matches"
else result FAIL "models/yolox_tiny.onnx" "checksum mismatch"; fi

if command -v git >/dev/null && git rev-parse --git-dir >/dev/null 2>&1; then
  head=$(git rev-parse --short HEAD)
  n=$(git status --porcelain 2>/dev/null | wc -l)
  if [[ $n -eq 0 ]]; then result OK "git working tree" "clean at $head"
  else result WARN "git working tree" "$n uncommitted file(s) on top of $head"; fi
  if [[ $OFFLINE -eq 1 ]]; then result SKIP "git remote" "offline"
  elif remote=$(timeout 20 git ls-remote origin refs/heads/main 2>/dev/null </dev/null | cut -f1) && [[ -n "$remote" ]]; then
    if [[ "$remote" == "$(git rev-parse HEAD)" ]]; then result OK "git remote" "same commit as origin/main"
    elif git merge-base --is-ancestor "$remote" HEAD 2>/dev/null; then
      result WARN "git remote" "local commits not pushed to origin/main"
    else result UPDATE "git remote" "origin/main has newer commits (${remote:0:7})"; action "cd $DIR && git pull"; fi
  else result SKIP "git remote" "cannot read origin without login or network; GitHub version not compared"; fi
fi

# ------------------------------------------------------------------ 2. Python requirements
section "2. Python requirements (installed / latest on PyPI)"
if [[ $HAVE_VENV -eq 1 ]]; then
  "$PY" -m pip list --format=json >"$TMP/installed.json" 2>/dev/null || echo '[]' >"$TMP/installed.json"
  echo '[]' >"$TMP/outdated.json"; LOOKUP=0; : >"$TMP/resolve"
  if [[ $OFFLINE -eq 0 ]]; then
    if timeout 180 "$PY" -m pip list --outdated --format=json >"$TMP/o.json" 2>"$TMP/err" \
       && ! grep -qiE 'connection broken|retrying|could not fetch' "$TMP/err"; then
      mv "$TMP/o.json" "$TMP/outdated.json"; LOOKUP=1
      # what pip would really choose when the packages must fit together
      "$PY" -c 'import json,sys; [print(p["name"]) for p in json.load(open(sys.argv[1]))]' "$TMP/installed.json" >"$TMP/names"
      timeout 300 "$PY" -m pip install --dry-run --upgrade --only-binary :all: -r "$TMP/names" 2>/dev/null \
        | sed -n 's/^Would install //p' >"$TMP/resolve"
    else result WARN "PyPI" "lookup failed; latest versions unknown"; fi
  fi
  "$PY" - "$TMP" "$LOOKUP" >"$TMP/rows" 2>"$TMP/err" <<'PYEOF'
import json, pathlib, re, sys
tmp, lookup = pathlib.Path(sys.argv[1]), sys.argv[2] == "1"
norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()
inst = {norm(p["name"]): p["version"] for p in json.loads((tmp / "installed.json").read_text())}
new = {norm(p["name"]): p["latest_version"] for p in json.loads((tmp / "outdated.json").read_text())}
fit = {}
for tok in (tmp / "resolve").read_text().split():
    name, _, ver = tok.rpartition("-")
    fit[norm(name)] = ver
def row(*a): print("\t".join(a))
def level(name):
    if not lookup: return "OK", "latest not checked"
    if name not in new: return "OK", "latest"
    text = f"-> {new[name]}"
    if fit and fit.get(name) != new[name]:
        text += f" (pip keeps {fit.get(name, inst[name])}: limited by other packages)"
    return "UPDATE", text
direct = set()
for fname in ("requirements.txt", "requirements-dev.txt"):
    for line in pathlib.Path(fname).read_text().splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"): continue
        m = re.match(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;]+))?", line)
        name, pin = norm(m[1]), m[2]
        direct.add(name); have = inst.get(name)
        if have is None:
            row("FAIL" if fname == "requirements.txt" else "WARN", m[1], f"not installed ({fname})")
        elif pin and have != pin:
            row("FAIL", m[1], f"{have} installed but {fname} pins {pin}")
        else:
            s, t = level(name); row(s, m[1], f"{have} {t}")
rest = sorted(set(inst) - direct)
for name in rest:
    s, t = level(name)
    if s != "OK": row(s, name, f"{inst[name]} {t} [indirect]")
n = sum(level(x)[0] == "OK" for x in rest)
row("OK", "indirect packages", f"{n} of {len(rest)} " + ("at the latest version" if lookup else "installed; latest not checked"))
PYEOF
  [[ -s "$TMP/rows" ]] || result FAIL "requirements" "analysis failed: $(tail -n 1 "$TMP/err")"
  while IFS=$'\t' read -r s n d; do result "$s" "$n" "$d"; done <"$TMP/rows"
  if grep -q '^FAIL' "$TMP/rows"; then action "$PY -m pip install -r $DIR/requirements.txt"; fi
  if grep -q '^UPDATE' "$TMP/rows"; then
    action "edit the pins in $DIR/requirements.txt, then: $PY -m pip install -r $DIR/requirements-dev.txt && $PY -m pytest -q && sudo systemctl restart nexus"
  fi
  if "$PY" -m pip check >"$TMP/out" 2>&1; then result OK "pip check" "no broken dependencies"
  else result FAIL "pip check" "$(first_line "$TMP/out")"; fi

  if [[ $OFFLINE -eq 1 ]]; then result SKIP "vulnerabilities" "offline"
  else
    "$PY" -c 'import json,sys
print(json.dumps({"queries":[{"package":{"name":p["name"],"ecosystem":"PyPI"},"version":p["version"]} for p in json.load(open(sys.argv[1]))]}))' \
      "$TMP/installed.json" >"$TMP/query.json"
    if curl -fsS -m 30 -H 'Content-Type: application/json' --data-binary "@$TMP/query.json" \
         https://api.osv.dev/v1/querybatch >"$TMP/osv.json" 2>/dev/null \
       && "$PY" - "$TMP" >"$TMP/vuln" 2>/dev/null <<'PYEOF'
import json, pathlib, sys
t = pathlib.Path(sys.argv[1])
pk = json.loads((t / "installed.json").read_text()); res = json.loads((t / "osv.json").read_text())["results"]
assert pk and len(pk) == len(res)
for p, r in zip(pk, res):
    ids = [v["id"] for v in r.get("vulns") or []]
    if ids: print(f"{p['name']}\t{p['version']}: {', '.join(ids[:4])}" + (f" +{len(ids) - 4}" if len(ids) > 4 else ""))
PYEOF
    then
      if [[ -s "$TMP/vuln" ]]; then while IFS=$'\t' read -r n d; do result WARN "vulnerable: $n" "$d"; done <"$TMP/vuln"
      else result OK "vulnerabilities" "none known for the installed versions (OSV.dev)"; fi
    else result WARN "vulnerabilities" "OSV.dev lookup failed; not checked"; fi
  fi
fi
leaf=$(sed -n 's/^ \* Leaflet \([0-9.]*\),.*/\1/p' static/vendor/leaflet/leaflet-src.esm.js 2>/dev/null | head -n 1)
if [[ -z "$leaf" ]]; then result WARN "Leaflet (map)" "bundled version not recognised"
elif [[ $OFFLINE -eq 1 ]]; then result OK "Leaflet (map)" "$leaf latest not checked"
else
  latest=$(curl -fsS -m 15 https://registry.npmjs.org/leaflet/latest 2>/dev/null | grep -o '"version":"[^"]*"' | head -n 1 | cut -d'"' -f4)
  if [[ -z "$latest" ]]; then result WARN "Leaflet (map)" "$leaf; npm lookup failed"
  elif [[ "$latest" == "$leaf" ]]; then result OK "Leaflet (map)" "$leaf latest"
  else result UPDATE "Leaflet (map)" "$leaf -> $latest (bundled in static/vendor, replace by hand)"; fi
fi

# ------------------------------------------------------------------ 3. Ubuntu packages used by NEXUS
section "3. Ubuntu packages used by NEXUS (installed / APT candidate)"
group() { sed -n "s/^$1=(\([^)]*\)).*/\1/p" scripts/install_dependencies.sh; }   # single source of the list
read -ra REQ <<<"$(group REQUIRED)"; read -ra REC <<<"$(group RECOMMENDED)"; read -ra OPTL <<<"$(group OPTIONAL)"
[[ ${#REQ[@]} -gt 0 ]] || result FAIL "package list" "REQUIRED not found in scripts/install_dependencies.sh"
pyver=$(python3 -c 'import sys; print("python%d.%d" % sys.version_info[:2])' 2>/dev/null)
PKG_UPD=()
pkg() {            # pkg NAME KIND
  local inst cand
  inst=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null)
  if [[ "$inst" != "installed "* ]]; then
    case "$2" in
      required) result FAIL "$1" "not installed (required)"; action "sudo $DIR/scripts/install_dependencies.sh --install" ;;
      recommended) result WARN "$1" "not installed (recommended)"; action "sudo $DIR/scripts/install_dependencies.sh --install" ;;
      *) result SKIP "$1" "not installed (optional)" ;;
    esac; return
  fi
  inst=${inst#installed }
  cand=$(apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
  if [[ -z "$cand" || "$cand" == "(none)" ]]; then result WARN "$1" "$inst; no APT candidate"
  elif dpkg --compare-versions "$cand" gt "$inst"; then result UPDATE "$1" "$inst -> $cand"; PKG_UPD+=("$1")
  else result OK "$1" "$inst"; fi
}
for p in "${REQ[@]}"; do pkg "$p" required; done
[[ -z "$pyver" ]] || pkg "$pyver" required
for p in "${REC[@]}"; do pkg "$p" recommended; done
for p in "${OPTL[@]}" tailscale cloudflared nftables; do pkg "$p" optional; done
[[ ${#PKG_UPD[@]} -eq 0 ]] || action "sudo apt-get update && sudo apt-get install --only-upgrade ${PKG_UPD[*]}"
stamp=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || stat -c %Y /var/lib/apt/lists 2>/dev/null || echo 0)
age=$(( ($(date +%s) - stamp) / 3600 ))
if (( age > 72 )); then result WARN "APT package lists" "last refreshed $age h ago; versions above may be old"; action "sudo apt-get update"
else result OK "APT package lists" "refreshed $age h ago"; fi

# ------------------------------------------------------------------ 4. running system
section "4. Running system"
if [[ -e /run/reboot-required ]]; then result WARN "reboot" "required by installed updates (kernel $(uname -r))"; action "sudo reboot   (at a quiet moment)"
else result OK "reboot" "not required (kernel $(uname -r))"; fi

newest() {         # newest change (epoch) among files/directories given on stdin
  xargs -r -d '\n' stat -L -c '%Z' 2>/dev/null | sort -n | tail -n 1
}
service() {        # service UNIT KIND NEWEST_EPOCH WHAT
  local unit=$1 state start epoch restarts
  if ! systemctl cat "$unit" >/dev/null 2>&1; then
    if [[ $2 == required ]]; then result FAIL "$unit" "not installed"; action "sudo $DIR/scripts/install.sh"
    else result SKIP "$unit" "not installed (optional)"; fi; return
  fi
  state=$(systemctl is-active "$unit" 2>/dev/null)
  if [[ "$state" != active ]]; then result FAIL "$unit" "$state"; action "journalctl -u $unit -n 50"; return; fi
  # unix format: `date -d` does not know local zone names such as WIB
  epoch=$(systemctl show "$unit" -p ActiveEnterTimestamp --value --timestamp=unix); epoch=${epoch#@}
  [[ "$epoch" =~ ^[0-9]+$ ]] || { result WARN "$unit" "active, but its start time is unknown"; return; }
  start=$(date -d "@$epoch" '+%F %T')
  restarts=$(systemctl show "$unit" -p NRestarts --value)
  if [[ -n "$3" ]] && (( $3 > epoch )); then
    result WARN "$unit" "running since $start, but $4 changed later ($(date -d "@$3" '+%F %T')): restart needed"
    action "sudo systemctl restart $unit"
  else result OK "$unit" "active since $start, runs current files (automatic restarts: $restarts)"; fi
}
pybin=$(readlink -f /usr/bin/python3)
code=$( { git ls-files '*.py' '*.sql' config 2>/dev/null | grep -vE '^(tests|acceptance)/'; echo "$pybin"
          find .venv/lib -maxdepth 4 -name '*.dist-info' 2>/dev/null; } | newest)
service nexus.service required "$code" "code, config, Python or packages"
service nexus-sec.service optional "$(printf '%s\n' /usr/local/lib/nexus-sec/nexus_sec.py "$pybin" | newest)" "helper or Python"
service nexus-fw.service optional "$(printf '%s\n' /usr/local/lib/nexus-fw/fw_daemon.py "$pybin" | newest)" "helper or Python"
service nexus-tailscaled.service optional "$(printf '%s\n' /usr/sbin/tailscaled | newest)" "tailscaled"

deployed() {       # installed root copy vs repository
  [[ -e "$2" ]] || { result SKIP "$3" "not installed (optional)"; return; }
  if cmp -s "$1" "$2"; then result OK "$3" "installed copy matches the repository"
  else result WARN "$3" "installed copy differs from the repository"; action "sudo $DIR/scripts/$4"; fi
}
deployed server_security/nexus_sec.py /usr/local/lib/nexus-sec/nexus_sec.py "helper nexus-sec" install-security-helper.sh
deployed firewall/fw_daemon.py /usr/local/lib/nexus-fw/fw_daemon.py "helper nexus-fw" install-firewall-helper.sh
if [[ $HAVE_VENV -eq 1 ]] && read -r D L < <("$PY" -c 'from config import load_settings as l; s = l(); print(s.data_dir, s.log_dir)' 2>/dev/null); then
  U=$(systemctl show nexus.service -p User --value 2>/dev/null); U=${U:-nexus}; G=$(id -gn "$U" 2>/dev/null || echo "$U")
  for u in nexus:install.sh nexus-sec:install-security-helper.sh nexus-fw:install-firewall-helper.sh; do
    n=${u%%:*}
    sed -e "s|@INSTALL_DIR@|$DIR|g" -e "s|@USER@|$U|g" -e "s|@GROUP@|$G|g" -e "s|@DATA_DIR@|$D|g" -e "s|@LOG_DIR@|$L|g" \
      "scripts/systemd/$n.service.in" >"$TMP/$n.service"
    deployed "$TMP/$n.service" "/etc/systemd/system/$n.service" "unit $n" "${u#*:}"
  done
fi
if [[ $HAVE_VENV -eq 1 ]]; then
  if out=$(scripts/health_check.sh 2>&1); then result OK "API health" "$(head -n 1 <<<"$out" | sed 's/^OK *//')"
  else result FAIL "API health" "$(head -n 1 <<<"$out")"; action "journalctl -u nexus -n 50"; fi
fi
use=$(df -P "$DIR" | awk 'NR==2 {print $5+0}')
if (( use >= 95 )); then result FAIL "disk space" "$use% used"
elif (( use >= 85 )); then result WARN "disk space" "$use% used"
else result OK "disk space" "$use% used"; fi

# ------------------------------------------------------------------ 5. tests
if [[ $TESTS -eq 1 ]]; then
  section "5. Automated tests"
  if [[ $HAVE_VENV -eq 1 ]] && "$PY" -c 'import pytest' 2>/dev/null; then
    # the suite writes hundreds of MB: keep it off a small /tmp (tmpfs, per-user quota) and clean up afterwards. Short path: Unix socket paths are limited to 107 characters
    TEST_TMP=$(mktemp -d /var/tmp/nx.XXXX) || TEST_TMP=$(mktemp -d)
    if TMPDIR="$TEST_TMP" "$PY" -m pytest -q -p no:cacheprovider --basetemp="$TEST_TMP/t" >"$TMP/pytest" 2>&1; then result OK pytest "$(tail -n 1 "$TMP/pytest")"
    else
      result FAIL pytest "$(tail -n 1 "$TMP/pytest")"
      while read -r line; do emit "            $line"; done < <(grep -E '^(FAILED|ERROR)' "$TMP/pytest" | cut -c1-200 | head -n 20)
    fi
  else result SKIP pytest "not installed (pip install -r requirements-dev.txt)"; fi
fi

# ------------------------------------------------------------------ summary
section "Summary"
emit "  OK ${COUNT[OK]} | UPDATE ${COUNT[UPDATE]} | WARN ${COUNT[WARN]} | FAIL ${COUNT[FAIL]} | SKIP ${COUNT[SKIP]}"
if [[ ${#FINDINGS[@]} -gt 0 ]]; then
  emit ""; emit "Needs attention:"; for f in "${FINDINGS[@]}"; do emit "$f"; done
else emit "  Everything checked is up to date."; fi
if [[ ${#ACTIONS[@]} -gt 0 ]]; then
  emit ""; emit "Suggested commands (nothing was run):"; for a in "${ACTIONS[@]}"; do emit "  $a"; done
fi
[[ ${COUNT[FAIL]} -eq 0 ]] || exit 1
[[ $STRICT -eq 0 || $(( COUNT[WARN] + COUNT[UPDATE] )) -eq 0 ]] || exit 1
exit 0
