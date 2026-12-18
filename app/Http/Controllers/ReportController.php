<?php

namespace App\Http\Controllers;

use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Services\CyberRiskIndexService;
use App\Services\RemediationCommandGenerator;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

class ReportController extends Controller
{
    /**
     * Stream open vulnerabilities as a downloadable CSV audit file (fleet-wide or single server).
     */
    public function exportCsv(Request $request): StreamedResponse
    {
        $serverId = $request->integer('server_id') ?: null;
        $environment = strtolower(trim($request->string('environment', '')->toString()));
        $tag = strtolower(trim($request->string('tag', '')->toString()));
        $server = $serverId ? Server::findOrFail($serverId) : null;

        $scopedServerIds = null;
        if (! $server && (in_array($environment, Server::ENVIRONMENTS, true) || $tag !== '')) {
            $scopedServerIds = Server::query()
                ->when(in_array($environment, Server::ENVIRONMENTS, true), fn ($q) => $q->environment($environment))
                ->get()
                ->when($tag !== '', fn ($col) => $col->filter(fn (Server $s) => $s->hasTag($tag)))
                ->pluck('id')
                ->all();
        }

        $slug = $server
            ? preg_replace('/[^a-zA-Z0-9_-]/', '-', $server->name)
            : ($environment !== '' ? $environment : ($tag !== '' ? "tag-{$tag}" : 'fleet'));
        $filename = 'vpspatrol-audit-'.$slug.'-'.now()->format('Y-m-d').'.csv';

        $query = ServerVulnerability::with(['server', 'cve'])
            ->activeRisk()
            ->when($server, fn ($q) => $q->where('server_id', $server->id))
            ->when($scopedServerIds !== null, fn ($q) => $q->whereIn('server_id', $scopedServerIds))
            ->orderByDesc('is_kev')
            ->orderBy('server_id')
            ->orderBy('package_name');

        return response()->streamDownload(function () use ($query): void {
            $out = fopen('php://output', 'w');
            if ($out === false) {
                return;
            }

            // UTF-8 BOM for Excel compatibility
            fwrite($out, "\xEF\xBB\xBF");

            fputcsv($out, [
                'Server Name',
                'Environment',
                'Tags',
                'Hostname',
                'OS',
                'CVE ID',
                'Severity',
                'CVSS Score',
                'EPSS Score (%)',
                'Exploited (KEV)',
                'KEV Due Date',
                'Package',
                'Installed Version',
                'Fixed Version',
                'Status',
                'Detected At',
            ]);

            $query->chunk(500, function ($rows) use ($out): void {
                foreach ($rows as $v) {
                    fputcsv($out, [
                        $this->csvSafe($v->server?->name ?? ''),
                        $this->csvSafe($v->server?->environment ?? 'production'),
                        $this->csvSafe(implode(', ', $v->server?->tags ?? [])),
                        $this->csvSafe($v->server?->hostname ?? ''),
                        $this->csvSafe(trim(($v->server?->os_distro ?? '').' '.($v->server?->os_version ?? ''))),
                        $this->csvSafe($v->cve?->cve_id ?? 'UNKNOWN'),
                        $this->csvSafe($v->cve?->severity ?? 'UNKNOWN'),
                        $v->cve?->cvss_score !== null ? number_format($v->cve->cvss_score, 1) : '',
                        $v->cve?->epss_score !== null ? number_format($v->cve->epss_score * 100, 2).'%' : '',
                        $v->is_kev ? 'YES' : 'NO',
                        $v->cve?->kev_due_date?->toDateString() ?? '',
                        $this->csvSafe($v->package_name),
                        $this->csvSafe($v->installed_version),
                        $this->csvSafe($v->fixed_version ?? ''),
                        $this->csvSafe($v->status),
                        $v->detected_at?->toIso8601String() ?? '',
                    ]);
                }
            });

            fclose($out);
        }, $filename, [
            'Content-Type' => 'text/csv; charset=UTF-8',
        ]);
    }

    /**
     * Render printable Executive Risk & Vulnerability Audit Report (Save as PDF via browser print).
     */
    public function executive(
        Request $request,
        CyberRiskIndexService $riskIndexService,
        RemediationCommandGenerator $remediationGenerator
    ): Response {
        $serverId = $request->integer('server_id') ?: null;
        $environment = strtolower(trim($request->string('environment', '')->toString()));
        $tag = strtolower(trim($request->string('tag', '')->toString()));
        $scopedServer = $serverId ? Server::findOrFail($serverId) : null;

        $servers = Server::query()
            ->when($scopedServer, fn ($q) => $q->where('id', $scopedServer->id))
            ->when(! $scopedServer && in_array($environment, Server::ENVIRONMENTS, true), fn ($q) => $q->environment($environment))
            ->orderByDesc('kev_count')
            ->orderByDesc('critical_count')
            ->orderBy('name')
            ->get()
            ->when(! $scopedServer && $tag !== '', fn ($col) => $col->filter(fn (Server $s) => $s->hasTag($tag))->values());

        $serverIds = $servers->pluck('id')->all();

        $topFindings = ServerVulnerability::with(['server', 'cve'])
            ->activeRisk()
            ->whereIn('server_id', $serverIds)
            ->get()
            ->sortByDesc(fn (ServerVulnerability $v) => [
                $v->is_kev ? 1 : 0,
                $v->cve?->cvss_score ?? -1,
            ])
            ->take(50)
            ->values()
            ->map(fn (ServerVulnerability $v): array => [
                'id' => $v->id,
                'server_name' => $v->server?->name ?? 'Unknown',
                'cve_id' => $v->cve?->cve_id ?? 'UNKNOWN',
                'severity' => $v->cve?->severity ?? 'UNKNOWN',
                'cvss_score' => $v->cve?->cvss_score,
                'is_kev' => $v->is_kev,
                'package_name' => $v->package_name,
                'installed_version' => $v->installed_version,
                'fixed_version' => $v->fixed_version,
            ]);

        $remediation = null;
        if ($scopedServer) {
            $openVulns = $scopedServer->openVulnerabilities()->with('cve')->get();
            $remediation = $remediationGenerator->generate($scopedServer, $openVulns);
        }

        return Inertia::render('Reports/Executive', [
            'generatedAt' => now()->format('Y-m-d H:i:s T'),
            'scope' => $scopedServer
                ? ['type' => 'server', 'id' => $scopedServer->id, 'label' => $scopedServer->name]
                : ['type' => 'fleet', 'id' => null, 'label' => 'All Fleet Servers'],
            'riskCurrent' => $riskIndexService->calculateCurrent(),
            'servers' => $servers->map(fn (Server $s): array => [
                'id' => $s->id,
                'name' => $s->name,
                'hostname' => $s->hostname,
                'os' => trim("{$s->os_distro} {$s->os_version}"),
                'kernel_version' => $s->kernel_version,
                'is_online' => $s->isOnline(),
                'packages_count' => $s->packages_count,
                'kev_count' => $s->kev_count,
                'critical_count' => $s->critical_count,
                'high_count' => $s->high_count,
                'medium_count' => $s->medium_count,
                'low_count' => $s->low_count,
            ]),
            'topFindings' => $topFindings,
            'remediation' => $remediation,
        ]);
    }

    /**
     * Neutralize spreadsheet formula injection characters (=, +, -, @).
     */
    protected function csvSafe(string $value): string
    {
        if ($value !== '' && in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            return "'".$value;
        }

        return $value;
    }
}
