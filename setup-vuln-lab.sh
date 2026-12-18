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

# Each entry:  "label|vulhub_subdir|host_port|sed_from|sed_to|compose_service|tag"
# sed_from/sed_to remap the published host port inside that scenario's
# docker-compose.yml. Leave both empty when the default port is already unique.
# compose_service = the service name in that scenario's docker-compose.yml
# (used to locate the container and plant the flag). tag = short flag label.
# (Values below were taken from the live vulhub compose files.)
SERVICES=(
  "Apache Struts2 S2-045 (CVE-2017-5638) RCE|struts2/s2-045|8081|\"8080:8080\"|\"8081:8080\"|struts2|STRUTS2"
  "Drupalgeddon2 (CVE-2018-7600) RCE|drupal/CVE-2018-7600|8082|\"8080:80\"|\"8082:80\"|web|DRUPAL"
  "Tomcat weak manager creds -> WAR deploy|tomcat/tomcat8|8083|\"8080:8080\"|\"8083:8080\"|tomcat|TOMCAT"
  "Shellshock (CVE-2014-6271) mod_cgi RCE|bash/CVE-2014-6271|8084|\"8080:80\"|\"8084:80\"|web|SHELLSHOCK"
  "phpMyAdmin (CVE-2018-12613) LFI -> RCE|phpmyadmin/CVE-2018-12613|8085|\"8080:80\"|\"8085:80\"|web|PHPMYADMIN"
  "Jenkins (CVE-2018-1000861) RCE|jenkins/CVE-2018-1000861|8086|\"8080:8080\"|\"8086:8080\"|jenkins|JENKINS"
  "Apache httpd 2.4.49 (CVE-2021-41773) path traversal RCE|httpd/CVE-2021-41773|8087|\"8080:80\"|\"8087:80\"|apache|HTTPD"
  "Webmin (CVE-2019-15107) RCE|webmin/CVE-2019-15107|10000|||web|WEBMIN"
  "Elasticsearch (CVE-2015-1427) Groovy RCE|elasticsearch/CVE-2015-1427|9200|||es|ELASTIC"
  "Samba 'SambaCry' (CVE-2017-7494) RCE|samba/CVE-2017-7494|445|||samba|SAMBA"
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

# Plant a unique capture-the-flag file inside a running container.
# Lands a world-readable flag at /flag.txt (any reverse shell can read it) and a
# root-only copy at /root/flag.txt (bonus objective for privilege-escalation boxes).
plant_flag() {
  local path="$1" svc="$2" tag="$3" label="$4" port="$5"
  local cid flag rnd
  cid=$(cd "$path" && $DC ps -q "$svc" 2>/dev/null | head -1)
  if [ -z "$cid" ]; then warn "  flag: no running container for service '$svc'"; return 0; fi
  rnd=$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')
  flag="UTM-PENTEST{${tag}_${rnd}}"
  docker exec "$cid" sh -c \
    "printf '%s\n' '$flag' > /flag.txt 2>/dev/null; chmod 644 /flag.txt 2>/dev/null; \
     printf '%s\n' '$flag' > /root/flag.txt 2>/dev/null; chmod 600 /root/flag.txt 2>/dev/null" \
    2>/dev/null || warn "  flag: could not write into container (no shell?)"
  printf '%-7s | %-55s | %s\n' "$port" "$label" "$flag" >> "$FLAGS_OUT"
  ok "  flag planted: $flag"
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
    printf "%-3s %-55s %-8s\n" "$i" "$LABEL" "$PORT"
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
    echo "# Students capture /flag.txt (any shell) or /root/flag.txt (root).";
    printf '%-7s | %-55s | %s\n' "PORT" "SERVICE" "FLAG"; } > "$FLAGS_OUT"
  local i=1
  for e in "${SERVICES[@]}"; do
    if [ ${#selection[@]} -eq 0 ] || printf '%s\n' "${selection[@]}" | grep -qx "$i"; then
      start_one "$e"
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
