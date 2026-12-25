#!/usr/bin/env bash
# VPSPatrol Lightweight Fleet Agent
# Zero daemon footprint (0 MB idle RAM) — runs via cron or systemd timer.
# Read-only on target host. Supports Debian/Ubuntu (dpkg), RHEL/Rocky/Alma/SUSE (rpm), and Alpine (apk).
set -euo pipefail

CONFIG_DIR="${VPSPATROL_CONFIG_DIR:-/etc/vpspatrol}"
AGENT_ENV_FILE="${CONFIG_DIR}/agent.env"
CONFIG_FILE="${CONFIG_DIR}/config.env"
TOKEN_FILE="${CONFIG_DIR}/token"

if [ -r "${CONFIG_FILE}" ]; then
  # shellcheck disable=SC1090
  . "${CONFIG_FILE}"
fi

if [ -r "${AGENT_ENV_FILE}" ]; then
  # shellcheck disable=SC1090
  . "${AGENT_ENV_FILE}"
fi

VPSPATROL_URL="${VPSPATROL_URL:-http://localhost:8000}"
VPSPATROL_URL="${VPSPATROL_URL%/}"
VPSPATROL_ENROLLMENT_KEY="${VPSPATROL_ENROLLMENT_KEY:-}"
VPSPATROL_TOKEN="${VPSPATROL_TOKEN:-}"

PAYLOAD_FILE="$(mktemp /tmp/vpspatrol-payload.XXXXXX.json)"
trap 'rm -f "${PAYLOAD_FILE:-}"' EXIT

HOSTNAME=$(hostname -f 2>/dev/null || hostname)
KERNEL=$(uname -r)
ARCH=$(uname -m)
OS_DISTRO="unknown"
OS_VERSION="unknown"

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_DISTRO=$(printf '%s' "${ID:-unknown}" | tr -d '\r\n' | cut -c1-48)
  OS_VERSION=$(printf '%s' "${VERSION_ID:-unknown}" | tr -d '\r\n' | cut -c1-48)
fi

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'
}

# Detect package manager
PKG_MGR="unknown"
if command -v dpkg-query >/dev/null 2>&1; then
  PKG_MGR="dpkg"
elif command -v rpm >/dev/null 2>&1; then
  PKG_MGR="rpm"
elif command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"
else
  echo "[vpspatrol] Error: unsupported package manager (requires dpkg, rpm, or apk)." >&2
  exit 1
fi

# Load existing per-server token if present
if [ -z "${VPSPATROL_TOKEN}" ] && [ -r "${TOKEN_FILE}" ]; then
  VPSPATROL_TOKEN=$(tr -d '[:space:]' < "${TOKEN_FILE}")
fi

# Auto-enroll on first run if no token exists yet
if [ -z "${VPSPATROL_TOKEN}" ]; then
  if [ -z "${VPSPATROL_ENROLLMENT_KEY}" ]; then
    echo "[vpspatrol] Error: neither ${TOKEN_FILE} nor VPSPATROL_ENROLLMENT_KEY is configured." >&2
    exit 1
  fi

  cat <<EOF > "${PAYLOAD_FILE}"
{
  "hostname": "$(json_escape "${HOSTNAME}")",
  "os_distro": "$(json_escape "${OS_DISTRO}")",
  "os_version": "$(json_escape "${OS_VERSION}")",
  "kernel_version": "$(json_escape "${KERNEL}")",
  "architecture": "$(json_escape "${ARCH}")",
  "package_manager": "${PKG_MGR}"
}
EOF

  ENROLL_RESP=$(curl -fsSL -X POST "${VPSPATROL_URL}/api/v1/enroll" \
    -H "X-Enrollment-Key: ${VPSPATROL_ENROLLMENT_KEY}" \
    -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    --data-binary "@${PAYLOAD_FILE}")

  # Extract JSON "token" field without requiring jq
  VPSPATROL_TOKEN=$(printf '%s' "${ENROLL_RESP}" | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

  if [ -z "${VPSPATROL_TOKEN}" ]; then
    echo "[vpspatrol] Error: enrollment succeeded but no new token returned (server may already be enrolled without a local token). Pass rotate_token or regenerate in UI." >&2
    exit 1
  fi

  mkdir -p "${CONFIG_DIR}"
  chmod 700 "${CONFIG_DIR}"
  printf '%s\n' "${VPSPATROL_TOKEN}" > "${TOKEN_FILE}"
  chmod 600 "${TOKEN_FILE}"
  printf "VPSPATROL_URL='%s'\nVPSPATROL_TOKEN='%s'\n" "${VPSPATROL_URL}" "${VPSPATROL_TOKEN}" > "${AGENT_ENV_FILE}"
  chmod 600 "${AGENT_ENV_FILE}"
  echo "[vpspatrol] Enrolled '${HOSTNAME}' and saved token to ${TOKEN_FILE}."
fi

# Collect installed packages
PKG_JSON="[]"
if [ "${PKG_MGR}" = "dpkg" ]; then
  PKG_JSON=$(dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\n' | awk -F'\t' '
    BEGIN { printf "[" }
    NR > 1 { printf "," }
    {
      gsub(/\\/, "\\\\", $1); gsub(/"/, "\\\"", $1);
      gsub(/\\/, "\\\\", $2); gsub(/"/, "\\\"", $2);
      gsub(/\\/, "\\\\", $3); gsub(/"/, "\\\"", $3);
      gsub(/\\/, "\\\\", $4); gsub(/"/, "\\\"", $4);
      src = ($4 != "" ? $4 : $1);
      printf "{\"name\":\"%s\",\"version\":\"%s\",\"architecture\":\"%s\",\"source_package\":\"%s\"}", $1, $2, $3, src
    }
    END { printf "]" }
  ')
elif [ "${PKG_MGR}" = "rpm" ]; then
  PKG_JSON=$(rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}\n' | awk -F'\t' '
    BEGIN { printf "[" }
    NR > 1 { printf "," }
    {
      gsub(/\\/, "\\\\", $1); gsub(/"/, "\\\"", $1);
      gsub(/\\/, "\\\\", $2); gsub(/"/, "\\\"", $2);
      gsub(/\\/, "\\\\", $3); gsub(/"/, "\\\"", $3);
      printf "{\"name\":\"%s\",\"version\":\"%s\",\"architecture\":\"%s\"}", $1, $2, $3
    }
    END { printf "]" }
  ')
elif [ "${PKG_MGR}" = "apk" ]; then
  PKG_JSON=$(apk list --installed 2>/dev/null | awk '
    BEGIN { printf "[" }
    {
      pkg=$1
      match(pkg, /-[0-9]/)
      if (RSTART > 0) {
        name = substr(pkg, 1, RSTART-1)
        ver  = substr(pkg, RSTART+1)
        if (count > 0) printf ","
        printf "{\"name\":\"%s\",\"version\":\"%s\"}", name, ver
        count++
      }
    }
    END { printf "]" }
  ')
fi

# Lightweight security hygiene checks (reboot, active-first multi-firewall, SSH root login)
REBOOT_REQ="false"
if [ -f /var/run/reboot-required ]; then
  REBOOT_REQ="true"
elif command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 || REBOOT_REQ="true"
fi

# Active-first firewall detection: check if ANY firewall is active before reporting false
FW_ACTIVE="false"
FW_TOOL="none"

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  FW_ACTIVE="true"
  FW_TOOL="ufw"
elif command -v csf >/dev/null 2>&1 && [ ! -f /etc/csf/csf.disable ] && (
  (command -v systemctl >/dev/null 2>&1 && (systemctl is-active --quiet lfd || systemctl is-active --quiet csf)) ||
  csf -l 2>/dev/null | grep -q "Chain "
); then
  FW_ACTIVE="true"
  FW_TOOL="csf"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  FW_ACTIVE="true"
  FW_TOOL="firewalld"
elif command -v systemctl >/dev/null 2>&1 && (
  systemctl is-active --quiet crowdsec-firewall-bouncer ||
  systemctl is-active --quiet crowdsec-nftables-bouncer ||
  systemctl is-active --quiet crowdsec-iptables-bouncer
); then
  FW_ACTIVE="true"
  FW_TOOL="crowdsec"
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nftables) || (command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q "chain "); then
  FW_ACTIVE="true"
  FW_TOOL="nftables"
elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | grep -qE "^(-A INPUT|-P INPUT (DROP|REJECT))"; then
  FW_ACTIVE="true"
  FW_TOOL="iptables"
else
  FW_ACTIVE="false"
  if command -v ufw >/dev/null 2>&1; then FW_TOOL="ufw"
  elif command -v csf >/dev/null 2>&1; then FW_TOOL="csf"
  elif command -v firewall-cmd >/dev/null 2>&1; then FW_TOOL="firewalld"
  elif command -v nft >/dev/null 2>&1; then FW_TOOL="nftables"
  elif command -v iptables >/dev/null 2>&1; then FW_TOOL="iptables"
  fi
fi

SSH_ROOT="unknown"
if [ -r /etc/ssh/sshd_config ]; then
  SSH_ROOT=$(awk 'tolower($1)=="permitrootlogin"{val=tolower($2)} END{print (val!=""?val:"unknown")}' /etc/ssh/sshd_config 2>/dev/null || echo "unknown")
fi

# Optional host-side Docker container metadata parsing (avoids nested shell escaping)
CONTAINERS_JSON="[]"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  CONTAINERS_JSON="["
  FIRST_CTR=1
  while IFS=$'\t' read -r CID CNAME CIMAGE; do
    [ -z "${CID}" ] && continue
    C_OS_RAW=$(docker exec "${CID}" cat /etc/os-release 2>/dev/null || true)
    C_DISTRO=$(printf '%s\n' "${C_OS_RAW}" | awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2; exit}' | tr -d '\r\n' | cut -c1-48)
    C_VER=$(printf '%s\n' "${C_OS_RAW}" | awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2; exit}' | tr -d '\r\n' | cut -c1-48)
    [ -z "${C_DISTRO}" ] && C_DISTRO="unknown"
    [ -z "${C_VER}" ] && C_VER="unknown"

    C_PKG_COUNT=0
    if C_OUT=$(docker exec "${CID}" dpkg-query -W -f='${Package}\n' 2>/dev/null); then
      C_PKG_COUNT=$(printf '%s\n' "${C_OUT}" | awk 'NF{c++} END{print c+0}')
    elif C_OUT=$(docker exec "${CID}" apk list --installed 2>/dev/null); then
      C_PKG_COUNT=$(printf '%s\n' "${C_OUT}" | awk 'NF{c++} END{print c+0}')
    elif C_OUT=$(docker exec "${CID}" rpm -qa 2>/dev/null); then
      C_PKG_COUNT=$(printf '%s\n' "${C_OUT}" | awk 'NF{c++} END{print c+0}')
    fi

    [ "${FIRST_CTR}" -eq 0 ] && CONTAINERS_JSON="${CONTAINERS_JSON},"
    FIRST_CTR=0
    CONTAINERS_JSON="${CONTAINERS_JSON}{\"id\":\"$(json_escape "${CID}")\",\"name\":\"$(json_escape "${CNAME}")\",\"image\":\"$(json_escape "${CIMAGE}")\",\"os_distro\":\"$(json_escape "${C_DISTRO}")\",\"os_version\":\"$(json_escape "${C_VER}")\",\"packages_count\":${C_PKG_COUNT}}"
  done < <(docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}' 2>/dev/null | head -n 50)
  CONTAINERS_JSON="${CONTAINERS_JSON}]"
fi

cat <<EOF > "${PAYLOAD_FILE}"
{
  "hostname": "$(json_escape "${HOSTNAME}")",
  "os_distro": "$(json_escape "${OS_DISTRO}")",
  "os_version": "$(json_escape "${OS_VERSION}")",
  "kernel_version": "$(json_escape "${KERNEL}")",
  "architecture": "$(json_escape "${ARCH}")",
  "package_manager": "${PKG_MGR}",
  "hygiene": {
    "reboot_required": ${REBOOT_REQ},
    "firewall_active": ${FW_ACTIVE},
    "firewall_tool": "$(json_escape "${FW_TOOL}")",
    "ssh_root_login": "$(json_escape "${SSH_ROOT}")"
  },
  "metadata": {
    "containers": ${CONTAINERS_JSON}
  },
  "packages": ${PKG_JSON}
}
EOF

curl -fsSL -X POST "${VPSPATROL_URL}/api/v1/ingest" \
  -H "Authorization: Bearer ${VPSPATROL_TOKEN}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  --data-binary "@${PAYLOAD_FILE}"
echo ""
