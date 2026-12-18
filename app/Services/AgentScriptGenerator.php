<?php

namespace App\Services;

class AgentScriptGenerator
{
    /**
     * Generate a copy-pasteable bash/curl one-liner + full script that collects
     * OS metadata and installed packages (dpkg / rpm / apk) and POSTs to /api/v1/ingest.
     */
    public function generate(string $token, ?string $baseUrl = null): array
    {
        $endpoint = rtrim($baseUrl ?: config('app.url', 'http://localhost:8000'), '/').'/api/v1/ingest';
        $safeToken = $token !== '' ? $token : '<YOUR_SERVER_API_TOKEN>';

        $script = <<<BASH
#!/usr/bin/env bash
set -euo pipefail

VPSPATROL_URL="{$endpoint}"
VPSPATROL_TOKEN="{$safeToken}"

HOSTNAME=\$(hostname -f 2>/dev/null || hostname)
KERNEL=\$(uname -r)
ARCH=\$(uname -m)
OS_DISTRO="unknown"
OS_VERSION="unknown"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_DISTRO="\${ID:-unknown}"
  OS_VERSION="\${VERSION_ID:-unknown}"
fi

PKG_MGR="unknown"
PKG_JSON="[]"

json_escape() {
  printf '%s' "\$1" | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g'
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
  SSH_ROOT=\$(awk 'tolower(\$1)=="permitrootlogin"{val=tolower(\$2)} END{print (val!=""?val:"unknown")}' /etc/ssh/sshd_config 2>/dev/null || echo "unknown")
fi

PAYLOAD=\$(cat <<EOF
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
  "packages": \$PKG_JSON
}
EOF
)

curl -fsSL -X POST "\$VPSPATROL_URL" \\
  -H "Authorization: Bearer \$VPSPATROL_TOKEN" \\
  -H "Accept: application/json" \\
  -H "Content-Type: application/json" \\
  --data-binary "\$PAYLOAD"
echo ""
BASH;

        $cronSnippet = "0 */6 * * * /usr/local/bin/vpspatrol-agent.sh >/var/log/vpspatrol-agent.log 2>&1";

        return [
            'endpoint' => $endpoint,
            'script' => $script,
            'cron' => $cronSnippet,
            'installCommand' => "cat << 'VPSPATROL_EOF' | sudo tee /usr/local/bin/vpspatrol-agent.sh >/dev/null\n{$script}\nVPSPATROL_EOF\nsudo chmod +x /usr/local/bin/vpspatrol-agent.sh && sudo /usr/local/bin/vpspatrol-agent.sh",
        ];
    }
}
