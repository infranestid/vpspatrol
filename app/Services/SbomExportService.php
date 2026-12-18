<?php

namespace App\Services;

use App\Models\Package;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Support\Str;

class SbomExportService
{
    /**
     * Generate a CycloneDX 1.5 JSON SBOM + VEX/Vulnerability payload for a Linux server.
     * Compatible with Dependency-Track, SecurityContext.com, Grype, Trivy, and compliance audits.
     *
     * @return array<string, mixed>
     */
    public function generateCycloneDx(Server $server): array
    {
        $packages = $server->packages()->orderBy('name')->get();
        $vulnerabilities = $server->vulnerabilities()
            ->notFixed()
            ->with('cve')
            ->get();

        $distroSlug = strtolower(trim((string) ($server->os_distro ?: 'linux')));
        $distroSlug = preg_replace('/[^a-z0-9._-]/', '-', $distroSlug) ?: 'linux';
        $purlType = $this->resolvePurlType($server);

        $components = [];
        $bomRefByPkg = [];

        foreach ($packages as $pkg) {
            /** @var Package $pkg */
            $purl = $this->buildPurl($purlType, $distroSlug, $pkg);
            $bomRef = $purl;
            $bomRefByPkg[strtolower($pkg->name).'|'.$pkg->version] = $bomRef;

            $component = [
                'type' => 'library',
                'bom-ref' => $bomRef,
                'name' => $pkg->name,
                'version' => $pkg->version,
                'purl' => $purl,
            ];

            $properties = [];
            if ($pkg->architecture) {
                $properties[] = ['name' => 'vpspatrol:arch', 'value' => $pkg->architecture];
            }
            if ($pkg->source_package) {
                $properties[] = ['name' => 'vpspatrol:source_package', 'value' => $pkg->source_package];
            }
            if ($pkg->ecosystem) {
                $properties[] = ['name' => 'vpspatrol:ecosystem', 'value' => $pkg->ecosystem];
            }
            if (! empty($properties)) {
                $component['properties'] = $properties;
            }

            $components[] = $component;
        }

        // Group findings by CVE ID for CycloneDX `vulnerabilities[]`
        $cdxVulns = [];
        foreach ($vulnerabilities->groupBy('cve_id') as $items) {
            /** @var ServerVulnerability $first */
            $first = $items->first();
            $cve = $first->cve;
            if (! $cve) {
                continue;
            }

            $ratings = [];
            if ($cve->cvss_score !== null) {
                $ratings[] = [
                    'source' => ['name' => 'NVD / OSV'],
                    'score' => $cve->cvss_score,
                    'severity' => strtolower($cve->severity ?: 'unknown'),
                    'method' => $cve->cvss_version === '4.0' ? 'CVSSv4' : 'CVSSv31',
                    'vector' => $cve->cvss_vector,
                ];
            }
            if ($cve->epss_score !== null) {
                $ratings[] = [
                    'source' => ['name' => 'FIRST.org EPSS', 'url' => 'https://www.first.org/epss/'],
                    'score' => $cve->epss_score,
                    'method' => 'other',
                    'justification' => sprintf('EPSS %.2f%% (percentile %.2f%%)', $cve->epss_score * 100, ($cve->epss_percentile ?? 0) * 100),
                ];
            }

            $affects = [];
            foreach ($items as $finding) {
                $key = strtolower($finding->package_name).'|'.$finding->installed_version;
                $ref = $bomRefByPkg[$key] ?? "pkg:{$purlType}/{$distroSlug}/".rawurlencode($finding->package_name).'@'.rawurlencode($finding->installed_version);

                $versionEntry = [
                    'version' => $finding->installed_version,
                    'status' => $finding->status === ServerVulnerability::STATUS_FALSE_POSITIVE ? 'unaffected' : 'affected',
                ];

                $affects[] = [
                    'ref' => $ref,
                    'versions' => [$versionEntry],
                ];
            }

            $vulnObj = [
                'id' => $cve->cve_id,
                'source' => [
                    'name' => str_starts_with($cve->cve_id, 'CVE-') ? 'CVE.org' : 'OSV.dev',
                    'url' => str_starts_with($cve->cve_id, 'CVE-')
                        ? "https://www.cve.org/CVERecord?id={$cve->cve_id}"
                        : "https://osv.dev/vulnerability/{$cve->cve_id}",
                ],
                'ratings' => $ratings,
                'description' => $cve->summary ?: $cve->description,
                'affects' => $affects,
            ];

            if ($first->is_kev) {
                $vulnObj['properties'] = [
                    ['name' => 'cisa:kev', 'value' => 'true'],
                    ...($cve->kev_due_date ? [['name' => 'cisa:kev_due_date', 'value' => $cve->kev_due_date->toDateString()]] : []),
                ];
            }

            $cdxVulns[] = $vulnObj;
        }

        return [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.5',
            'serialNumber' => 'urn:uuid:'.Str::uuid()->toString(),
            'version' => 1,
            'metadata' => [
                'timestamp' => now()->toIso8601String(),
                'tools' => [
                    'components' => [
                        [
                            'type' => 'application',
                            'name' => config('app.name', 'VPSPatrol'),
                            'version' => '1.0.0',
                        ],
                    ],
                ],
                'component' => [
                    'type' => 'operating-system',
                    'bom-ref' => 'server:'.$server->uuid,
                    'name' => $server->name,
                    'version' => trim(($server->os_distro ?? 'linux').' '.($server->os_version ?? '')),
                    'properties' => array_values(array_filter([
                        ['name' => 'vpspatrol:hostname', 'value' => (string) ($server->hostname ?? '')],
                        ['name' => 'vpspatrol:environment', 'value' => (string) ($server->environment ?? 'production')],
                        ! empty($server->tags) ? ['name' => 'vpspatrol:tags', 'value' => implode(',', $server->tags)] : null,
                        $server->kernel_version ? ['name' => 'vpspatrol:kernel', 'value' => $server->kernel_version] : null,
                        $server->architecture ? ['name' => 'vpspatrol:architecture', 'value' => $server->architecture] : null,
                    ])),
                ],
            ],
            'components' => $components,
            'vulnerabilities' => $cdxVulns,
        ];
    }

    protected function resolvePurlType(Server $server): string
    {
        $pm = strtolower((string) $server->package_manager);
        $distro = strtolower((string) $server->os_distro);

        return match (true) {
            $pm === 'dpkg' || str_contains($distro, 'ubuntu') || str_contains($distro, 'debian') => 'deb',
            $pm === 'apk' || str_contains($distro, 'alpine') || str_contains($distro, 'wolfi') => 'apk',
            $pm === 'rpm' || str_contains($distro, 'rocky') || str_contains($distro, 'alma') || str_contains($distro, 'rhel') || str_contains($distro, 'suse') => 'rpm',
            default => 'generic',
        };
    }

    protected function buildPurl(string $purlType, string $distroSlug, Package $pkg): string
    {
        $name = rawurlencode($pkg->name);
        $version = rawurlencode($pkg->version);
        $qualifiers = [];

        if ($pkg->architecture) {
            $qualifiers[] = 'arch='.rawurlencode($pkg->architecture);
        }
        if ($pkg->source_package && $pkg->source_package !== $pkg->name) {
            $qualifiers[] = 'upstream='.rawurlencode($pkg->source_package);
        }

        $qs = ! empty($qualifiers) ? '?'.implode('&', $qualifiers) : '';

        return "pkg:{$purlType}/{$distroSlug}/{$name}@{$version}{$qs}";
    }
}
