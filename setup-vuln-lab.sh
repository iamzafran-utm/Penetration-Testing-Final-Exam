#!/usr/bin/env bash
#
# setup-vuln-lab.sh — Penetration Testing exam lab builder
# -----------------------------------------------------------------------------
# Spins up a set of DELIBERATELY VULNERABLE services, each on its own TCP port,
# using Docker + the vulhub project (https://github.com/vulhub/vulhub).
#
# Every service below has a PUBLICLY VERIFIED, working exploit (CVE + a
# Metasploit module or a documented PoC). The difficulty is "easy but not
# trivial": students must identify the service/version and run a known exploit
# chain — not just type a one-character backdoor like the vsftpd 2.3.4 smiley.
#
#   !!  SAFETY  !!
#   - Run this ONLY on an isolated lab host/VM (NAT or host-only network).
#   - NEVER expose these ports to the internet or a shared campus LAN.
#   - These containers are intended to be compromised. Rebuild, do not clean.
#
# Usage:
#   sudo ./setup-vuln-lab.sh up        # install deps + start all services
#   sudo ./setup-vuln-lab.sh down      # stop and remove all services
#   sudo ./setup-vuln-lab.sh status    # show which services are running
#   sudo ./setup-vuln-lab.sh list      # print the service/port/CVE table
#   sudo ./setup-vuln-lab.sh up 1 3 5  # start only selected services (by #)
#
# Tested on Ubuntu/Debian. Docker steps use the official convenience script,
# which also supports RHEL/Fedora/CentOS.
# -----------------------------------------------------------------------------

set -euo pipefail

# ----------------------------- configuration ---------------------------------

# Where vulhub is cloned. Override with VULHUB_DIR=/path ./setup-vuln-lab.sh ...
VULHUB_DIR="${VULHUB_DIR:-/opt/vulhub}"
VULHUB_REPO="https://github.com/vulhub/vulhub.git"

# Bind address for every published port. Default 0.0.0.0 (reachable from the
# student network). Set LAB_BIND=127.0.0.1 to keep it host-only while testing.
LAB_BIND="${LAB_BIND:-0.0.0.0}"

# File the per-run flags are recorded to (INSTRUCTOR copy — keep secret).
FLAGS_OUT="${FLAGS_OUT:-./lab-flags.txt}"

# Where the single flag is hidden in each box. A believable "sensitive loot"
# location so students must enumerate the filesystem (not just cat /flag.txt).
LOOT_DIR="${LOOT_DIR:-/home/finance}"
LOOT_FILE="${LOOT_FILE:-financial_report_2026Q4.txt}"

# --- Privilege escalation (misconfigured cron, taught in the course deck) ----
# No separate box: the cron misconfig is injected INTO the boxes whose web
# exploit lands a NON-root shell (the PHP/Apache boxes => reverse shell as
# www-data). After the student gets any of those footholds, they find three
# root cron jobs, exactly one on a world-writable script (overwrite.sh, 777),
# rewrite it, and cron runs it as root — exposing the root-only flag.
#
# CRON_PRIVESC_BOXES = the SERVICES index numbers to add the cron setup to.
# All boxes in this lab land a NON-root shell, so every one supports the
# escalation: 1 Drupal (www-data), 2 Shellshock (www-data/daemon),
# 3 phpMyAdmin (www-data), 4 Jenkins (jenkins user), 5 httpd (daemon).
CRON_PRIVESC_BOXES="${CRON_PRIVESC_BOXES:-1 2 3 4 5}"
PRIVESC_ROOT_FLAG="${PRIVESC_ROOT_FLAG:-/home/finance/.audit_root_token.txt}"

# Each entry:  "label|vulhub_subdir|host_port|sed_from|sed_to|compose_service|tag"
# sed_from/sed_to remap the published host port inside that scenario's
# docker-compose.yml. Leave both empty when the default port is already unique.
# compose_service = the service name in that scenario's docker-compose.yml
# (used to locate the container and plant the flag). tag = short flag label.
# (Values below were taken from the live vulhub compose files.)
SERVICES=(
  "Drupalgeddon2 (CVE-2018-7600) RCE|drupal/CVE-2018-7600|8082|\"8080:80\"|\"8082:80\"|web|DRUPAL"
  "Shellshock (CVE-2014-6271) mod_cgi RCE|bash/CVE-2014-6271|8084|\"8080:80\"|\"8084:80\"|web|SHELLSHOCK"
  "phpMyAdmin (CVE-2018-12613) LFI -> RCE|phpmyadmin/CVE-2018-12613|8085|\"8080:80\"|\"8085:80\"|web|PHPMYADMIN"
  "Jenkins (CVE-2018-1000861) RCE|jenkins/CVE-2018-1000861|8086|\"8080:8080\"|\"8086:8080\"|jenkins|JENKINS"
  "Apache httpd 2.4.49 (CVE-2021-41773) path traversal RCE|httpd/CVE-2021-41773|8087|\"8080:80\"|\"8087:80\"|apache|HTTPD"
)

# ----------------------------- helpers ----------------------------------------

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_yel=$'\e[33m'; c_blu=$'\e[36m'; c_off=$'\e[0m'
info()  { echo "${c_blu}[*]${c_off} $*"; }
ok()    { echo "${c_grn}[+]${c_off} $*"; }
warn()  { echo "${c_yel}[!]${c_off} $*"; }
die()   { echo "${c_red}[-]${c_off} $*" >&2; exit 1; }

require_root() {
  [ "$(id -u)" -eq 0 ] || die "Please run as root (sudo $0 $*)."
}

# docker compose (v2 plugin) or docker-compose (v1). Sets $DC.
detect_compose() {
  if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
  else
    die "No docker compose found even after install."
  fi
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "Docker already installed and running."
  else
    info "Installing Docker Engine via get.docker.com ..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker 2>/dev/null || service docker start || true
  fi
  # Ensure a compose implementation exists.
  if ! docker compose version >/dev/null 2>&1 && ! command -v docker-compose >/dev/null 2>&1; then
    info "Installing docker compose plugin ..."
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update -y && apt-get install -y docker-compose-plugin || \
      apt-get install -y docker-compose || true
    fi
  fi
  detect_compose
  ok "Using compose command: $DC"
}

clone_vulhub() {
  if [ -d "$VULHUB_DIR/.git" ]; then
    ok "vulhub already present at $VULHUB_DIR"
  else
    info "Cloning vulhub into $VULHUB_DIR ..."
    mkdir -p "$(dirname "$VULHUB_DIR")"
    git clone --depth 1 "$VULHUB_REPO" "$VULHUB_DIR"
  fi
}

# Parse one SERVICES entry into globals: LABEL DIR PORT SFROM STO
parse_entry() {
  IFS='|' read -r LABEL DIR PORT SFROM STO SVC TAG <<< "$1"
}

# Plant ONE unique flag inside a running container, hidden in a realistic
# "sensitive financial report" directory (kept shallow so it isn't too hard).
# The folder and file are world-readable so any shell the student lands
# (web/service user or root) can reach them after light enumeration — e.g.
# `ls -la /home`, `find / -iname '*financ*' 2>/dev/null`.
plant_flag() {
  local path="$1" svc="$2" tag="$3" label="$4" port="$5"
  local cid flag rnd full
  cid=$(cd "$path" && $DC ps -q "$svc" 2>/dev/null | head -1)
  if [ -z "$cid" ]; then warn "  flag: no running container for service '$svc'"; return 0; fi
  rnd=$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')
  flag="UTM-PENTEST{${tag}_${rnd}}"
  full="$LOOT_DIR/$LOOT_FILE"
  docker exec -u 0 "$cid" sh -c "
    mkdir -p '$LOOT_DIR' 2>/dev/null
    cat > '$full' 2>/dev/null <<DOC
CONFIDENTIAL - Finance Department - Internal Use Only
=====================================================
Company:              Northwind Trading Sdn Bhd
Reporting period:     Fiscal Year 2026, Quarter 4
Prepared by:          finance.controller@northwind.local

Gross revenue:        RM 48,250,000
Operating expenses:   RM 31,110,000
Net profit:           RM  9,870,000
Cash reserves:        RM 14,400,000
Pending acquisition:  Project ORION (undisclosed, board-only)

Document integrity / audit token: $flag
DOC
    chmod 755 '$LOOT_DIR' 2>/dev/null
    chmod 644 '$full' 2>/dev/null
  " 2>/dev/null || warn "  flag: could not write into container (no shell?)"
  printf '%-7s | %-28s | %-50s | %s\n' "$port" "${label%% (*}" "$full" "$flag" >> "$FLAGS_OUT"
  ok "  flag planted in $full"
}

# Inject the misconfigured-cron privilege-escalation setup INTO a running box,
# and plant the root-only flag. The student reaches this via that box's own web
# exploit (reverse shell as the non-root web user), then escalates.
# $1 = compose path, $2 = compose service, $3 = short service label, $4 = port
inject_cron_privesc() {
  local path="$1" svc="$2" label="$3" port="$4"
  local cid rnd rflag
  cid=$(cd "$path" && $DC ps -q "$svc" 2>/dev/null | head -1)
  if [ -z "$cid" ]; then warn "  privesc: no running container for '$svc'"; return 0; fi

  rnd=$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')
  rflag="UTM-PENTEST{PRIVESC_ROOT_${rnd}}"

  # Runs inside the container as root (docker exec -u 0, so it works even on
  # images like Jenkins that set a non-root USER). Installs cron
  # if the image lacks it, writes three root cron jobs (one on a 777 script),
  # starts cron, and drops the root-only flag (mode 600) in the finance dir.
  docker exec -u 0 "$cid" sh -c "
    set -e 2>/dev/null
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v cron >/dev/null 2>&1 && ! command -v crond >/dev/null 2>&1; then
      (apt-get update -qq && apt-get install -y -qq cron) >/dev/null 2>&1 || true
    fi
    mkdir -p /usr/local/bin /home/finance 2>/dev/null
    printf '%s\n' '#!/bin/bash' '# Nightly finance backup (placeholder)' '/bin/true' > /usr/local/bin/backup.sh
    printf '%s\n' '#!/bin/bash' '# Temp cleanup (placeholder)'          '/bin/true' > /usr/local/bin/cleanup.sh
    printf '%s\n' '#!/bin/bash' '# Refreshes finance figures; runs as root via cron.' ':' > /usr/local/bin/overwrite.sh
    chown root:root /usr/local/bin/backup.sh /usr/local/bin/cleanup.sh /usr/local/bin/overwrite.sh 2>/dev/null
    chmod 755 /usr/local/bin/backup.sh
    chmod 700 /usr/local/bin/cleanup.sh
    chmod 777 /usr/local/bin/overwrite.sh
    cat > /etc/crontab <<CRON
# /etc/crontab  —  finance server
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# Finance backup   — SAFE: root-owned script, mode 755 (not writable by others)
*/5 *   * * *   root   /usr/local/bin/backup.sh
# Temp cleanup     — SAFE: root-owned script, mode 700 (root only)
0   2   * * *   root   /usr/local/bin/cleanup.sh
# Finance refresh  — MISCONFIGURED: world-writable script (777), runs as root
*   *   * * *   root   /usr/local/bin/overwrite.sh
CRON
    chown root:root /etc/crontab 2>/dev/null; chmod 644 /etc/crontab
    # Start the cron daemon in the background (name differs across images).
    (cron || /usr/sbin/cron || crond || /usr/sbin/crond || service cron start) >/dev/null 2>&1 &
    # Root-only flag — unreadable by the web user until they escalate via cron.
    printf '%s\n' '$rflag' > '$PRIVESC_ROOT_FLAG'
    chown root:root '$PRIVESC_ROOT_FLAG' 2>/dev/null
    chmod 600 '$PRIVESC_ROOT_FLAG'
  " 2>/dev/null || { warn "  privesc: could not set up cron in container"; return 0; }

  printf '%-7s | %-28s | %-50s | %s\n' "$port" "${label%% (*} ROOT" "$PRIVESC_ROOT_FLAG" "$rflag" >> "$FLAGS_OUT"
  ok "  privesc cron injected; root-only flag at $PRIVESC_ROOT_FLAG (escalate via cron)"
}

remap_port() {
  # $1 = compose file, $2 = sed_from, $3 = sed_to
  [ -z "$2" ] && return 0
  local f="$1"
  # Only rewrite once; keep a .orig backup so re-runs stay correct.
  [ -f "$f.orig" ] || cp "$f" "$f.orig"
  cp "$f.orig" "$f"
  # Bind to LAB_BIND and remap the published host port.
  sed -i "s#${2}#\"${LAB_BIND}:$(echo "$3" | tr -d '\"')\"#" "$f"
}

bind_only() {
  # For services keeping their default port: still pin them to LAB_BIND.
  # $1 = compose file, $2 = host_port
  local f="$1" p="$2"
  [ -f "$f.orig" ] || cp "$f" "$f.orig"
  cp "$f.orig" "$f"
  # Prefix the "<port>:" publish lines with the bind address.
  sed -i "s#- \"${p}:#- \"${LAB_BIND}:${p}:#" "$f"
}

start_one() {
  parse_entry "$1"
  local idx="${2:-0}"
  local path="$VULHUB_DIR/$DIR"
  local f="$path/docker-compose.yml"
  [ -f "$f" ] || { warn "Skipping '$LABEL' — $DIR not found in vulhub (layout changed?)."; return 0; }

  info "Starting: $LABEL  ->  ${LAB_BIND}:${PORT}"
  if [ -n "$SFROM" ]; then
    remap_port "$f" "$SFROM" "$STO"
  else
    bind_only "$f" "$PORT"
  fi
  ( cd "$path" && $DC up -d --build )
  ok "Up: $LABEL (port $PORT)"
  # Give the container a moment to boot, then plant the flag.
  sleep 3
  plant_flag "$path" "$SVC" "$TAG" "$LABEL" "$PORT"
  # On the configured boxes, also inject the misconfigured-cron privesc + root flag.
  if printf '%s\n' $CRON_PRIVESC_BOXES | grep -qx "$idx"; then
    info "  adding privilege-escalation cron misconfig to this box..."
    inject_cron_privesc "$path" "$SVC" "$LABEL" "$PORT"
  fi
}

stop_one() {
  parse_entry "$1"
  local path="$VULHUB_DIR/$DIR"
  [ -f "$path/docker-compose.yml" ] || return 0
  ( cd "$path" && $DC down -v 2>/dev/null ) || true
}

print_table() {
  printf "\n%-3s %-55s %-8s\n" "#" "SERVICE (CVE)" "PORT"
  printf "%s\n" "---------------------------------------------------------------------------"
  local i=1
  for e in "${SERVICES[@]}"; do
    parse_entry "$e"
    local tail=""
    printf '%s\n' $CRON_PRIVESC_BOXES | grep -qx "$i" && tail="  [+ cron privesc]"
    printf "%-3s %-55s %-8s\n" "$i" "$LABEL$tail" "$PORT"
    i=$((i+1))
  done
  echo
}

# ----------------------------- commands ---------------------------------------

cmd_up() {
  require_root "$@"
  install_docker
  clone_vulhub
  shift || true
  local selection=("$@")
  # Fresh flag ledger for this run (instructor copy).
  { echo "# Lab flags generated $(date '+%Y-%m-%d %H:%M:%S')  — INSTRUCTOR ONLY, keep secret";
    echo "# Foothold flag per box at $LOOT_DIR/$LOOT_FILE; privesc boxes also have";
    echo "# a root-only flag at $PRIVESC_ROOT_FLAG (readable only after cron escalation).";
    printf '%-7s | %-28s | %-50s | %s\n' "PORT" "SERVICE" "PATH" "FLAG"; } > "$FLAGS_OUT"
  local i=1
  for e in "${SERVICES[@]}"; do
    if [ ${#selection[@]} -eq 0 ] || printf '%s\n' "${selection[@]}" | grep -qx "$i"; then
      start_one "$e" "$i"
    fi
    i=$((i+1))
  done
  echo
  ok "Lab is up. Service map:"
  print_table
  ok "Flags for this run written to: $FLAGS_OUT  (INSTRUCTOR ONLY — keep secret)"
  warn "Reminder: isolated lab only. Do not expose these ports to the internet."
}

cmd_down() {
  require_root "$@"
  detect_compose 2>/dev/null || DC="docker compose"
  for e in "${SERVICES[@]}"; do stop_one "$e"; done
  ok "All lab services stopped and removed."
}

cmd_status() {
  detect_compose 2>/dev/null || DC="docker compose"
  for e in "${SERVICES[@]}"; do
    parse_entry "$e"
    local path="$VULHUB_DIR/$DIR"
    if [ -f "$path/docker-compose.yml" ]; then
      local state
      state="$(cd "$path" && $DC ps --status running -q 2>/dev/null | wc -l)"
      if [ "${state:-0}" -gt 0 ]; then ok  "RUNNING  $LABEL (port $PORT)"
      else                              warn "stopped  $LABEL (port $PORT)"; fi
    fi
  done
}

# ----------------------------- main -------------------------------------------

case "${1:-}" in
  up)     cmd_up "$@";;
  down)   cmd_down "$@";;
  status) cmd_status;;
  list)   print_table;;
  *)      echo "Usage: sudo $0 {up|down|status|list} [service numbers...]"; print_table;;
esac
