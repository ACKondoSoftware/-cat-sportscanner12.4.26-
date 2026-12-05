#!/usr/bin/env bash
# cat's portscanner — CatSDK Edition
# Single-file, procedural, tested with a cat on the keyboard.
# © AC Kondo 1999–2026
#
# TCP connect scanner using bash's /dev/tcp. No nc, no nmap, no deps.
# Note: this is a connect() scan — no raw sockets, no root needed.

set -uo pipefail

VERSION="0.1.1"
CAT="🐱"

# ─── defaults ───
HOST=""
PORTSPEC="common"
TIMEOUT=1
PARALLEL=100
OUTPUT="text"
VERBOSE=0
BANNER=0
NOCOLOR=0

# ─── colors ───
if [[ -t 1 ]] && [[ "${NO_COLOR:-}" == "" ]] && [[ "$NOCOLOR" == "0" ]]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_OK=$'\033[1;32m'
  C_ERR=$'\033[1;31m'; C_HEAD=$'\033[1;36m'; C_WARN=$'\033[1;33m'; C_BOLD=$'\033[1m'
else
  C_RESET=""; C_DIM=""; C_OK=""; C_ERR=""; C_HEAD=""; C_WARN=""; C_BOLD=""
fi

# ─── lifecycle ───
TMPDIR_SCAN=""
cleanup() { [[ -n "$TMPDIR_SCAN" && -d "$TMPDIR_SCAN" ]] && rm -rf "$TMPDIR_SCAN"; }
trap cleanup EXIT INT TERM

# ─── helpers ───
usage() {
  cat <<EOF
${CAT} cat's portscanner v${VERSION} — CatSDK Edition

Usage: $(basename "$0") <host> [options]

Options:
  -p, --ports SPEC      Ports: "22,80,443" | "1-1024" | "common"  [default: common]
  -t, --timeout SECS    Per-port connect timeout in seconds       [default: 1]
  -j, --parallel N      Concurrent workers                        [default: 100]
  -o, --output FMT      text | json | csv                         [default: text]
  -b, --banner          Best-effort banner grab on open ports
  -v, --verbose         Also show closed/filtered ports
  -n, --no-color        Disable ANSI colors
  -h, --help            Show this help
      --version         Show version

Examples:
  $(basename "$0") example.com -p common
  $(basename "$0") 192.168.1.1 -p 1-1024 -j 200
  $(basename "$0") 10.0.0.1 -p 22,80,443 -o json -b
EOF
}

die() { printf '%serror:%s %s\n' "$C_ERR" "$C_RESET" "$*" >&2; exit 1; }

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

service_name() {
  local port=$1 proto="${2:-tcp}" name
  name=$(awk -v p="$port" -v pr="$proto" '
    /^#/ { next }
    NF < 2 { next }
    { split($2, a, "/"); if (a[1] == p && a[2] == pr) { print $1; exit } }
  ' /etc/services 2>/dev/null)
  printf '%s' "${name:--}"
}

scan_port() {
  local host=$1 port=$2
  timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$host/$port && exec 3<&- 3>&-" 2>/dev/null
}

grab_banner() {
  local host=$1 port=$2
  timeout 2 bash -c "
    exec 3<>/dev/tcp/$host/$port || exit 1
    head -c 128 <&3
  " 2>/dev/null | tr -d '\r\0' | tr '\n' ' ' | head -c 80
}

parse_ports() {
  local spec="$1"
  local -a result=()

  if [[ "$spec" == "common" ]]; then
    result=(21 22 23 25 53 80 110 111 135 139 143 443 445 465 587 993 995
            1433 1521 3306 3389 5432 5900 6379 8000 8080 8443 27017)
    printf '%s\n' "${result[@]}"
    return 0
  fi

  IFS=',' read -ra parts <<< "$spec"
  for part in "${parts[@]}"; do
    if [[ "$part" == *-* ]]; then
      local lo="${part%%-*}" hi="${part##*-}"
      [[ "$lo" =~ ^[0-9]+$ ]] || { printf 'bad range: %s\n' "$part" >&2; return 1; }
      [[ "$hi" =~ ^[0-9]+$ ]] || { printf 'bad range: %s\n' "$part" >&2; return 1; }
      (( lo >= 1 && lo <= 65535 )) || { printf 'out of range: %s\n' "$lo" >&2; return 1; }
      (( hi >= 1 && hi <= 65535 )) || { printf 'out of range: %s\n' "$hi" >&2; return 1; }
      (( lo <= hi )) || { local t=$lo; lo=$hi; hi=$t; }
      for ((p=lo; p<=hi; p++)); do result+=("$p"); done
    else
      [[ "$part" =~ ^[0-9]+$ ]] || { printf 'bad port: %s\n' "$part" >&2; return 1; }
      (( part >= 1 && part <= 65535 )) || { printf 'out of range: %s\n' "$part" >&2; return 1; }
      result+=("$part")
    fi
  done
  printf '%s\n' "${result[@]}"
}

# ─── arg parsing ───
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)       usage; exit 0 ;;
    --version)       echo "cat's portscanner ${VERSION}"; exit 0 ;;
    -p|--ports)      PORTSPEC="${2:-}"; shift 2 ;;
    -t|--timeout)    TIMEOUT="${2:-}"; shift 2 ;;
    -j|--parallel)   PARALLEL="${2:-}"; shift 2 ;;
    -o|--output)     OUTPUT="${2:-}"; shift 2 ;;
    -b|--banner)     BANNER=1; shift ;;
    -v|--verbose)    VERBOSE=1; shift ;;
    -n|--no-color)   NOCOLOR=1; shift ;;
    --) shift; break ;;
    -*) die "unknown option: $1 (try --help)" ;;
    *)
      if [[ -z "$HOST" ]]; then HOST="$1"; shift
      else die "unexpected argument: $1"; fi
      ;;
  esac
done
[[ -z "$HOST" ]] && { usage; exit 1; }

# ─── validation ───
[[ "$HOST" =~ ^[a-zA-Z0-9._:-]+$ ]] || die "invalid host: $HOST"
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] && (( TIMEOUT >= 1 )) || die "timeout must be >= 1"
[[ "$PARALLEL" =~ ^[0-9]+$ ]] && (( PARALLEL >= 1 )) || die "parallel must be >= 1"
[[ "$OUTPUT" =~ ^(text|json|csv)$ ]] || die "output must be text|json|csv"

mapfile -t PORTS < <(parse_ports "$PORTSPEC" | sort -n -u) || die "bad port spec"
(( ${#PORTS[@]} > 0 )) || die "no ports to scan"

# ─── scan ───
TMPDIR_SCAN=$(mktemp -d)
RESULT_FILE="$TMPDIR_SCAN/results"

START_TS=$(date +%s)
RUNNING=0
for port in "${PORTS[@]}"; do
  (
    state="closed"; svc="-"; ban=""
    if scan_port "$HOST" "$port"; then
      state="open"
      svc=$(service_name "$port")
      (( BANNER )) && ban=$(grab_banner "$HOST" "$port")
    fi
    if [[ "$state" == "open" ]] || (( VERBOSE )); then
      flock -x 9
      printf '%s\t%s\t%s\t%s\n' "$port" "$state" "$svc" "$ban" >&9
    fi
  ) 9>>"$RESULT_FILE" &
  RUNNING=$((RUNNING + 1))
  if (( RUNNING >= PARALLEL )); then
    wait -n 2>/dev/null || true
    RUNNING=$((RUNNING - 1))
  fi
done
wait
END_TS=$(date +%s)
ELAPSED=$(( END_TS - START_TS ))

# ─── output ───
sort -n -u "$RESULT_FILE" > "$RESULT_FILE.sorted" 2>/dev/null || true
OPEN_COUNT=$(awk -F'\t' '$2=="open"' "$RESULT_FILE.sorted" | wc -l | tr -d ' ')
TOTAL=${#PORTS[@]}

case "$OUTPUT" in
  json)
    printf '{\n'
    printf '  "scanner": "cat'"'"'s portscanner %s",\n' "$VERSION"
    printf '  "host": "%s",\n' "$(json_escape "$HOST")"
    printf '  "portspec": "%s",\n' "$(json_escape "$PORTSPEC")"
    printf '  "scanned": %d,\n' "$TOTAL"
    printf '  "open": %d,\n' "$OPEN_COUNT"
    printf '  "elapsed_s": %d,\n' "$ELAPSED"
    printf '  "results": [\n'
    first=1
    while IFS=$'\t' read -r port state svc ban; do
      [[ -z "$port" ]] && continue
      (( first )) || printf ',\n'
      first=0
      printf '    {"port": %d, "state": "%s", "service": "%s", "banner": "%s"}' \
        "$port" "$state" "$(json_escape "$svc")" "$(json_escape "$ban")"
    done < "$RESULT_FILE.sorted"
    printf '\n  ]\n}\n'
    ;;
  csv)
    printf 'port,state,service,banner\n'
    while IFS=$'\t' read -r port state svc ban; do
      [[ -z "$port" ]] && continue
      printf '%s,%s,%s,"%s"\n' "$port" "$state" "$svc" "$ban"
    done < "$RESULT_FILE.sorted"
    ;;
  text|*)
    printf '%s%s cat'"'"'s portscanner %s%s\n' "$C_HEAD" "$CAT" "$VERSION" "$C_RESET"
    printf '  %shost%s   %s%s%s\n' "$C_DIM" "$C_RESET" "$C_BOLD" "$HOST" "$C_RESET"
    printf '  %sports%s  %s  %stimeout%s %ss  %sworkers%s %s\n' \
      "$C_DIM" "$C_RESET" "$PORTSPEC" \
      "$C_DIM" "$C_RESET" "$TIMEOUT" \
      "$C_DIM" "$C_RESET" "$PARALLEL"
    printf '%s\n' "────────────────────────────────────────────────────────────────────"
    printf '  %s%-6s %-7s %-14s %s%s\n' "$C_BOLD" "PORT" "STATE" "SERVICE" "BANNER" "$C_RESET"
    printf '%s\n' "────────────────────────────────────────────────────────────────────"
    while IFS=$'\t' read -r port state svc ban; do
      [[ -z "$port" ]] && continue
      if [[ "$state" == "open" ]]; then
        printf '  %s%-6d %-7s%s %-14s %s%s%s\n' \
          "$C_OK" "$port" "$state" "$C_RESET" "$svc" "$C_DIM" "$ban" "$C_RESET"
      else
        printf '  %s%-6d %-7s%s %-14s\n' \
          "$C_DIM" "$port" "$state" "$C_RESET" "$svc"
      fi
    done < "$RESULT_FILE.sorted"
    printf '%s\n' "────────────────────────────────────────────────────────────────────"
    printf '  %s%d%s open / %s%d%s not open  ·  %d scanned in %ds\n' \
      "$C_OK" "$OPEN_COUNT" "$C_RESET" \
      "$C_DIM" "$((TOTAL - OPEN_COUNT))" "$C_RESET" \
      "$TOTAL" "$ELAPSED"
    if (( OPEN_COUNT == 0 )); then
      printf '  %snote:%s host %s didn'"'"'t answer on any scanned port — try -t 3 or check connectivity\n' \
        "$C_WARN" "$C_RESET" "$HOST"
    fi
    ;;
esac

# ─── EOF ───
# CatSDK status: this one actually closes its quotes. 🐱
# (Yes, we know the pattern. No, we're not sorry.)