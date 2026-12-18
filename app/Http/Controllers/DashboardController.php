<?php

namespace App\Http\Controllers;

use App\Models\Server;
use App\Services\CyberRiskIndexService;
use App\Services\FleetCacheService;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class DashboardController extends Controller
{
    public function __invoke(
        Request $request,
        CyberRiskIndexService $riskIndexService,
        FleetCacheService $fleetCache
    ): Response {
        $statusFilter = $request->string('filter', 'all')->toString();
        $environmentFilter = strtolower(trim($request->string('environment', 'all')->toString()));
        $tagFilter = strtolower(trim($request->string('tag', '')->toString()));
        $search = trim($request->string('search', '')->toString());

        $serversQuery = Server::query()
            ->orderByDesc('kev_count')
            ->orderByDesc('critical_count')
            ->orderByDesc('high_count')
            ->orderBy('name');

        if ($statusFilter === 'vulnerable') {
            $serversQuery->vulnerable();
        } elseif ($statusFilter === 'clean') {
            $serversQuery->clean();
        }

        if (in_array($environmentFilter, Server::ENVIRONMENTS, true)) {
            $serversQuery->environment($environmentFilter);
        } else {
            $environmentFilter = 'all';
        }

        if ($search !== '') {
            $needle = '%'.strtolower($search).'%';
            $serversQuery->where(function ($q) use ($needle): void {
                $q->whereRaw('LOWER(name) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(hostname, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(ip_address, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(os_distro, \'\')) LIKE ?', [$needle]);
            });
        }

        $allTags = Server::whereNotNull('tags')
            ->pluck('tags')
            ->flatten()
            ->filter(fn ($t) => is_string($t) && $t !== '')
            ->unique()
            ->sort()
            ->values()
            ->all();

        $servers = $serversQuery->get()
            ->when($tagFilter !== '', fn ($col) => $col->filter(fn (Server $s) => $s->hasTag($tagFilter))->values())
            ->map(fn (Server $server): array => [
                'id' => $server->id,
                'uuid' => $server->uuid,
                'name' => $server->name,
                'environment' => $server->environment ?? 'production',
                'tags' => $server->tags ?? [],
                'hostname' => $server->hostname,
                'ip_address' => $server->ip_address,
                'os_distro' => $server->os_distro,
                'os_version' => $server->os_version,
                'kernel_version' => $server->kernel_version,
                'package_manager' => $server->package_manager,
                'status' => $server->status,
                'is_online' => $server->isOnline(),
                'is_vulnerable' => $server->isVulnerable(),
                'scan_status' => $server->scan_status,
                'last_seen_at' => $server->last_seen_at?->toIso8601String(),
                'last_scanned_at' => $server->last_scanned_at?->toIso8601String(),
                'packages_count' => $server->packages_count,
                'critical_count' => $server->critical_count,
                'high_count' => $server->high_count,
                'medium_count' => $server->medium_count,
                'low_count' => $server->low_count,
                'kev_count' => $server->kev_count,
                'reboot_required' => (bool) $server->reboot_required,
                'firewall_active' => $server->firewall_active,
                'ssh_root_login' => $server->ssh_root_login,
                'total_vulns' => $server->totalOpenVulnerabilities(),
            ]);

        return Inertia::render('Dashboard', [
            'kpis' => $fleetCache->getDashboardKpis(),
            'riskIndex' => $fleetCache->getRiskIndexPayload($riskIndexService, 30),
            'servers' => $servers,
            'availableTags' => $allTags,
            'filters' => [
                'filter' => $statusFilter,
                'environment' => $environmentFilter,
                'tag' => $tagFilter,
                'search' => $search,
            ],
        ]);
    }
}
