<?php

namespace App\Services;

class AgentScriptGenerator
{
    /**
     * Generate a copy-pasteable bash/curl one-liner + full script that collects
     * OS metadata, security hygiene, and installed packages (dpkg / rpm / apk)
     * and POSTs to /api/v1/ingest via a temp file (avoids ARG_MAX limits).
     */
    public function generate(string $token, ?string $baseUrl = null): array
    {
        $endpoint = rtrim($baseUrl ?: config('app.url', 'http://localhost:8000'), '/').'/api/v1/ingest';
        $safeToken = $token !== '' ? $token : '<YOUR_SERVER_API_TOKEN>';
        $singleQuotedToken = str_replace("'", "'\"'\"'", $safeToken);

        $script = <<<BASH
#!/usr/bin/env bash
set -euo pipefail

AGENT_ENV="/etc/vpspatrol/agent.env"
if [ -r "\$AGENT_ENV" ]; then
  # shellcheck disable=SC1090
  . "\$AGENT_ENV"
fi

VPSPATROL_URL="\${VPSPATROL_URL:-{$endpoint}}"
VPSPATROL_TOKEN="\${VPSPATROL_TOKEN:-{$singleQuotedToken}}"

PAYLOAD_FILE="\$(mktemp /tmp/vpspatrol-payload.XXXXXX.json)"
trap 'rm -f "\${PAYLOAD_FILE:-}"' EXIT

HOSTNAME=\$(hostname -f 2>/dev/null || hostname)
KERNEL=\$(uname -r)
ARCH=\$(uname -m)
OS_DISTRO="unknown"
OS_VERSION="unknown"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_DISTRO=\$(printf '%s' "\${ID:-unknown}" | tr -d '\\r\\n' | cut -c1-48)
  OS_VERSION=\$(printf '%s' "\${VERSION_ID:-unknown}" | tr -d '\\r\\n' | cut -c1-48)
fi

PKG_MGR="unknown"
PKG_JSON="[]"

json_escape() {
  printf '%s' "\$1" | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g' | tr -d '\\r\\n'
}

if command -v dpkg-query >/dev/null 2>&1; then
  PKG_MGR="dpkg"
  PKG_JSON=\$(dpkg-query -W -f='\${Package}\\t\${Version}\\t\${Architecture}\\t\${source:Package}\\n' | awk -F'\\t' '
    BEGIN { printf "[" }
    NR > 1 { printf "," }
    {
      gsub(/\\\\/, "\\\\\\\\", \$1); gsub(/"/, "\\\\\\"", \$1);
      gsub(/\\\\/, "\\\\\\\\", \$2); gsub(/"/, "\\\\\\"", \$2);
      gsub(/\\\\/, "\\\\\\\\", \$3); gsub(/"/, "\\\\\\"", \$3);
      gsub(/\\\\/, "\\\\\\\\", \$4); gsub(/"/, "\\\\\\"", \$4);
      src = (\$4 != "" ? \$4 : \$1);
      printf "{\\"name\\":\\"%s\\",\\"version\\":\\"%s\\",\\"architecture\\":\\"%s\\",\\"source_package\\":\\"%s\\"}", \$1, \$2, \$3, src
    }
    END { printf "]" }
  ')
elif command -v rpm >/dev/null 2>&1; then
  PKG_MGR="rpm"
  PKG_JSON=\$(rpm -qa --qf '%{NAME}\\t%{EVR}\\t%{ARCH}\\n' | awk -F'\\t' '
    BEGIN { printf "[" }
    NR > 1 { printf "," }
    {
      gsub(/\\\\/, "\\\\\\\\", \$1); gsub(/"/, "\\\\\\"", \$1);
      gsub(/\\\\/, "\\\\\\\\", \$2); gsub(/"/, "\\\\\\"", \$2);
      gsub(/\\\\/, "\\\\\\\\", \$3); gsub(/"/, "\\\\\\"", \$3);
      printf "{\\"name\\":\\"%s\\",\\"version\\":\\"%s\\",\\"architecture\\":\\"%s\\"}", \$1, \$2, \$3
    }
    END { printf "]" }
  ')
elif command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"
  PKG_JSON=\$(apk list --installed 2>/dev/null | awk '
    BEGIN { printf "[" }
    {
      pkg=\$1
      match(pkg, /-[0-9]/)
      if (RSTART > 0) {
        name = substr(pkg, 1, RSTART-1)
        ver  = substr(pkg, RSTART+1)
        if (count > 0) printf ","
        printf "{\\"name\\":\\"%s\\",\\"version\\":\\"%s\\"}", name, ver
        count++
      }
    }
    END { printf "]" }
  ')
else
  echo "Error: Unsupported package manager (requires dpkg, rpm, or apk)." >&2
  exit 1
fi

# Lightweight security hygiene checks (reboot, active-first multi-firewall, SSH root login)
REBOOT_REQ="false"
if [ -f /var/run/reboot-required ]; then
  REBOOT_REQ="true"
elif command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 || REBOOT_REQ="true"
fi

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
  SSH_ROOT=\$(awk 'tolower(\$1)=="permitrootlogin"{val=tolower(\$2)} END{print (val!=""?val:"unknown")}' /etc/ssh/sshd_config 2>/dev/null || echo "unknown")
fi

# Optional host-side Docker container metadata parsing (avoids nested shell escaping)
CONTAINERS_JSON="[]"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  CONTAINERS_JSON="["
  FIRST_CTR=1
  while IFS=\$'\t' read -r CID CNAME CIMAGE; do
    [ -z "\$CID" ] && continue
    C_OS_RAW=\$(docker exec "\$CID" cat /etc/os-release 2>/dev/null || true)
    C_DISTRO=\$(printf '%s\n' "\$C_OS_RAW" | awk -F= '\$1=="ID"{gsub(/"/,"",\$2); print \$2; exit}' | tr -d '\\r\\n' | cut -c1-48)
    C_VER=\$(printf '%s\n' "\$C_OS_RAW" | awk -F= '\$1=="VERSION_ID"{gsub(/"/,"",\$2); print \$2; exit}' | tr -d '\\r\\n' | cut -c1-48)
    [ -z "\$C_DISTRO" ] && C_DISTRO="unknown"
    [ -z "\$C_VER" ] && C_VER="unknown"

    C_PKG_COUNT=0
    if C_OUT=\$(docker exec "\$CID" dpkg-query -W -f='\${Package}\\n' 2>/dev/null); then
      C_PKG_COUNT=\$(printf '%s\n' "\$C_OUT" | awk 'NF{c++} END{print c+0}')
    elif C_OUT=\$(docker exec "\$CID" apk list --installed 2>/dev/null); then
      C_PKG_COUNT=\$(printf '%s\n' "\$C_OUT" | awk 'NF{c++} END{print c+0}')
    elif C_OUT=\$(docker exec "\$CID" rpm -qa 2>/dev/null); then
      C_PKG_COUNT=\$(printf '%s\n' "\$C_OUT" | awk 'NF{c++} END{print c+0}')
    fi

    [ "\$FIRST_CTR" -eq 0 ] && CONTAINERS_JSON="\${CONTAINERS_JSON},"
    FIRST_CTR=0
    CONTAINERS_JSON="\${CONTAINERS_JSON}{\\"id\\":\\"\$(json_escape "\$CID")\\",\\"name\\":\\"\$(json_escape "\$CNAME")\\",\\"image\\":\\"\$(json_escape "\$CIMAGE")\\",\\"os_distro\\":\\"\$(json_escape "\$C_DISTRO")\\",\\"os_version\\":\\"\$(json_escape "\$C_VER")\\",\\"packages_count\\":\${C_PKG_COUNT}}"
  done < <(docker ps --format '{{.ID}}\\t{{.Names}}\\t{{.Image}}' 2>/dev/null | head -n 50)
  CONTAINERS_JSON="\${CONTAINERS_JSON}]"
fi

cat <<EOF > "\$PAYLOAD_FILE"
{
  "hostname": "\$(json_escape "\$HOSTNAME")",
  "os_distro": "\$(json_escape "\$OS_DISTRO")",
  "os_version": "\$(json_escape "\$OS_VERSION")",
  "kernel_version": "\$(json_escape "\$KERNEL")",
  "architecture": "\$(json_escape "\$ARCH")",
  "package_manager": "\$PKG_MGR",
  "hygiene": {
    "reboot_required": \$REBOOT_REQ,
    "firewall_active": \$FW_ACTIVE,
    "firewall_tool": "\$(json_escape "\$FW_TOOL")",
    "ssh_root_login": "\$(json_escape "\$SSH_ROOT")"
  },
  "metadata": {
    "containers": \$CONTAINERS_JSON
  },
  "packages": \$PKG_JSON
}
EOF

curl -fsSL -X POST "\$VPSPATROL_URL" \\
  -H "Authorization: Bearer \$VPSPATROL_TOKEN" \\
  -H "Accept: application/json" \\
  -H "Content-Type: application/json" \\
  --data-binary "@\${PAYLOAD_FILE}"
echo ""
BASH;

        $cronSnippet = implode("\n", [
            '0 */6 * * * root /usr/local/bin/vpspatrol-agent.sh >/var/log/vpspatrol-agent.log 2>&1',
            '@reboot root sleep 30 && /usr/local/bin/vpspatrol-agent.sh >/var/log/vpspatrol-agent.log 2>&1',
        ]);

        $installCommand = implode("\n", [
            'sudo mkdir -p /etc/vpspatrol && sudo chmod 700 /etc/vpspatrol',
            "cat << 'VPSPATROL_ENV_EOF' | sudo tee /etc/vpspatrol/agent.env >/dev/null",
            "VPSPATROL_URL='{$endpoint}'",
            "VPSPATROL_TOKEN='{$singleQuotedToken}'",
            'VPSPATROL_ENV_EOF',
            'sudo chmod 600 /etc/vpspatrol/agent.env',
            "cat << 'VPSPATROL_EOF' | sudo tee /usr/local/bin/vpspatrol-agent.sh >/dev/null",
            $script,
            'VPSPATROL_EOF',
            'sudo chmod +x /usr/local/bin/vpspatrol-agent.sh',
            "cat << 'VPSPATROL_CRON_EOF' | sudo tee /etc/cron.d/vpspatrol >/dev/null",
            'SHELL=/bin/bash',
            'PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin',
            $cronSnippet,
            'VPSPATROL_CRON_EOF',
            'sudo chmod 644 /etc/cron.d/vpspatrol && sudo /usr/local/bin/vpspatrol-agent.sh',
        ]);

        return [
            'endpoint' => $endpoint,
            'script' => $script,
            'cron' => $cronSnippet,
            'installCommand' => $installCommand,
        ];
    }
}
