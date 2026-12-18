#!/usr/bin/env bash
# VPSPatrol Lightweight Fleet Agent
# Zero daemon footprint (0 MB idle RAM) — runs via cron or systemd timer.
# Supports Debian/Ubuntu (dpkg), RHEL/Rocky/Alma (rpm), and Alpine (apk).
set -euo pipefail

CONFIG_DIR="${VPSPATROL_CONFIG_DIR:-/etc/vpspatrol}"
CONFIG_FILE="${CONFIG_DIR}/config.env"
TOKEN_FILE="${CONFIG_DIR}/token"

if [ -r "${CONFIG_FILE}" ]; then
  # shellcheck disable=SC1090
  . "${CONFIG_FILE}"
fi

VPSPATROL_URL="${VPSPATROL_URL:-http://localhost:8000}"
VPSPATROL_URL="${VPSPATROL_URL%/}"
VPSPATROL_ENROLLMENT_KEY="${VPSPATROL_ENROLLMENT_KEY:-}"
VPSPATROL_TOKEN="${VPSPATROL_TOKEN:-}"

HOSTNAME=$(hostname -f 2>/dev/null || hostname)
KERNEL=$(uname -r)
ARCH=$(uname -m)
OS_DISTRO="unknown"
OS_VERSION="unknown"

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_DISTRO="${ID:-unknown}"
  OS_VERSION="${VERSION_ID:-unknown}"
fi

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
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

  ENROLL_PAYLOAD=$(cat <<EOF
{
  "hostname": "$(json_escape "${HOSTNAME}")",
  "os_distro": "$(json_escape "${OS_DISTRO}")",
  "os_version": "$(json_escape "${OS_VERSION}")",
  "kernel_version": "$(json_escape "${KERNEL}")",
  "architecture": "$(json_escape "${ARCH}")",
  "package_manager": "${PKG_MGR}"
}
EOF
)

  ENROLL_RESP=$(curl -fsSL -X POST "${VPSPATROL_URL}/api/v1/enroll" \
    -H "X-Enrollment-Key: ${VPSPATROL_ENROLLMENT_KEY}" \
    -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    --data-binary "${ENROLL_PAYLOAD}")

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

# Lightweight security hygiene checks (reboot, firewall, SSH root login)
REBOOT_REQ="false"
if [ -f /var/run/reboot-required ]; then
  REBOOT_REQ="true"
elif command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 || REBOOT_REQ="true"
fi

FW_ACTIVE="null"
FW_TOOL="none"
if command -v ufw >/dev/null 2>&1; then
  FW_TOOL="ufw"
  if ufw status 2>/dev/null | grep -qi "Status: active"; then FW_ACTIVE="true"; else FW_ACTIVE="false"; fi
elif command -v firewall-cmd >/dev/null 2>&1; then
  FW_TOOL="firewalld"
  if firewall-cmd --state >/dev/null 2>&1; then FW_ACTIVE="true"; else FW_ACTIVE="false"; fi
elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files nftables.service >/dev/null 2>&1; then
  FW_TOOL="nftables"
  if systemctl is-active --quiet nftables; then FW_ACTIVE="true"; else FW_ACTIVE="false"; fi
fi

SSH_ROOT="unknown"
if [ -r /etc/ssh/sshd_config ]; then
  SSH_ROOT=$(awk 'tolower($1)=="permitrootlogin"{val=tolower($2)} END{print (val!=""?val:"unknown")}' /etc/ssh/sshd_config 2>/dev/null || echo "unknown")
fi

PAYLOAD=$(cat <<EOF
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
  "packages": ${PKG_JSON}
}
EOF
)

curl -fsSL -X POST "${VPSPATROL_URL}/api/v1/ingest" \
  -H "Authorization: Bearer ${VPSPATROL_TOKEN}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  --data-binary "${PAYLOAD}"
echo ""
