<?php

namespace App\Services;

use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Support\Collection;

class RemediationCommandGenerator
{
    /**
     * Generate safe, copy-pasteable upgrade commands (Bash/SSH & Ansible)
     * for a server's open vulnerabilities.
     *
     * @param  Collection<int, ServerVulnerability>  $openVulnerabilities
     * @return array<string, mixed>
     */
    public function generate(Server $server, Collection $openVulnerabilities): array
    {
        $manager = $this->resolvePackageManager($server);

        $allPatchable = [];
        $urgentPatchable = []; // CRITICAL or Exploited (KEV)
        $unfixedOnly = [];

        foreach ($openVulnerabilities as $vuln) {
            if ($vuln->status !== ServerVulnerability::STATUS_OPEN) {
                continue;
            }

            $pkg = $this->sanitizePackageName((string) $vuln->package_name);
            if ($pkg === null) {
                continue;
            }

            $isUrgent = $vuln->is_kev || strtoupper((string) ($vuln->cve?->severity ?? '')) === 'CRITICAL';

            if (! empty($vuln->fixed_version)) {
                $allPatchable[$pkg] = true;
                if ($isUrgent) {
                    $urgentPatchable[$pkg] = true;
                }
            } else {
                $unfixedOnly[$pkg] = true;
            }
        }

        // Packages that have at least one fixable CVE shouldn't be listed as unfixed-only
        foreach (array_keys($allPatchable) as $fixedPkg) {
            unset($unfixedOnly[$fixedPkg]);
        }

        $allPackages = array_keys($allPatchable);
        sort($allPackages);

        $urgentPackages = array_keys($urgentPatchable);
        sort($urgentPackages);

        $unfixedPackages = array_keys($unfixedOnly);
        sort($unfixedPackages);

        $hostTarget = $this->sanitizeHostTarget($server->hostname ?: $server->name);

        return [
            'package_manager' => $manager,
            'all_packages' => $allPackages,
            'urgent_packages' => $urgentPackages,
            'unfixed_packages' => $unfixedPackages,
            'commands' => [
                'all' => [
                    'bash' => $this->buildBashCommand($manager, $allPackages),
                    'ansible' => $this->buildAnsibleCommand($hostTarget, $allPackages),
                ],
                'urgent' => [
                    'bash' => $this->buildBashCommand($manager, $urgentPackages),
                    'ansible' => $this->buildAnsibleCommand($hostTarget, $urgentPackages),
                ],
            ],
        ];
    }

    protected function resolvePackageManager(Server $server): string
    {
        $distro = strtolower(trim((string) $server->os_distro));

        if (str_contains($distro, 'suse') || str_contains($distro, 'sles') || str_contains($distro, 'sled')) {
            return 'zypper';
        }

        $pm = strtolower(trim((string) $server->package_manager));
        if ($pm === 'dpkg') {
            return 'apt';
        }
        if ($pm === 'apk') {
            return 'apk';
        }
        if ($pm === 'rpm') {
            return 'dnf';
        }

        return match (true) {
            str_contains($distro, 'ubuntu'), str_contains($distro, 'debian') => 'apt',
            str_contains($distro, 'alpine'), str_contains($distro, 'wolfi'), str_contains($distro, 'chainguard') => 'apk',
            default => 'dnf',
        };
    }

    /**
     * @param  array<int, string>  $packages
     */
    protected function buildBashCommand(string $manager, array $packages): ?string
    {
        if (empty($packages)) {
            return null;
        }

        $pkgList = implode(' ', $packages);

        return match ($manager) {
            'apt' => "sudo apt-get update && sudo apt-get install --only-upgrade -y {$pkgList}",
            'apk' => "sudo apk update && sudo apk upgrade {$pkgList}",
            'zypper' => "sudo zypper refresh && sudo zypper update -y {$pkgList}",
            default => "sudo dnf upgrade -y {$pkgList}",
        };
    }

    /**
     * @param  array<int, string>  $packages
     */
    protected function buildAnsibleCommand(string $hostTarget, array $packages): ?string
    {
        if (empty($packages)) {
            return null;
        }

        $pkgCsv = implode(',', $packages);

        return "ansible {$hostTarget} -i ansible/inventory.ini -b -m ansible.builtin.package -a \"name={$pkgCsv} state=latest update_cache=true\"";
    }

    protected function sanitizePackageName(string $name): ?string
    {
        $name = trim($name);
        if ($name === '' || ! preg_match('/^[a-zA-Z0-9.+:_-]+$/', $name)) {
            return null;
        }

        return $name;
    }

    protected function sanitizeHostTarget(string $host): string
    {
        $clean = preg_replace('/[^a-zA-Z0-9._-]/', '', trim($host));

        return $clean !== '' ? $clean : 'vps_fleet';
    }
}
