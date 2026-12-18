<?php

namespace App\Services;

use App\Models\CisaKev;
use App\Models\Cve;
use App\Models\OsvMirrorSync;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Support\Facades\Cache;

class FleetCacheService
{
    public const KEY_DASHBOARD_KPIS = 'vpspatrol:dashboard:kpis:v1';
    public const KEY_RISK_INDEX_30D = 'vpspatrol:dashboard:risk_index:30d:v1';
    public const KEY_SIDEBAR_STATS = 'vpspatrol:sidebar:stats:v1';

    public const TTL_SECONDS = 60;

    /**
     * Get cached fleet KPIs (auto-invalidated on any server/vulnerability/KEV mutation).
     *
     * @return array<string, int>
     */
    public function getDashboardKpis(): array
    {
        return Cache::remember(
            self::KEY_DASHBOARD_KPIS,
            now()->addSeconds(self::TTL_SECONDS),
            fn (): array => [
                'total_servers' => Server::count(),
                'online_servers' => Server::where('status', 'online')->count(),
                'active_cves' => ServerVulnerability::activeRisk()->count(),
                'critical_servers' => Server::where('critical_count', '>', 0)->count(),
                'kev_findings' => ServerVulnerability::activeRisk()->kev()->count(),
                'kev_catalog_size' => CisaKev::count(),
            ]
        );
    }

    /**
     * Get cached Cyber Risk Index 30-day dashboard payload.
     *
     * @return array<string, mixed>
     */
    public function getRiskIndexPayload(CyberRiskIndexService $riskIndexService, int $days = 30): array
    {
        if ($days !== 30) {
            return $riskIndexService->getDashboardPayload($days);
        }

        return Cache::remember(
            self::KEY_RISK_INDEX_30D,
            now()->addSeconds(self::TTL_SECONDS),
            fn (): array => $riskIndexService->getDashboardPayload(30)
        );
    }

    /**
     * Get cached sidebar counter badges & feed health indicators.
     *
     * @return array<string, int>
     */
    public function getSidebarStats(): array
    {
        return Cache::remember(
            self::KEY_SIDEBAR_STATS,
            now()->addSeconds(self::TTL_SECONDS),
            fn (): array => [
                'servers_count' => Server::count(),
                'active_cves' => ServerVulnerability::activeRisk()->count(),
                'kev_findings' => ServerVulnerability::activeRisk()->kev()->count(),
                'accepted_risk_count' => ServerVulnerability::whereIn('status', [
                    ServerVulnerability::STATUS_ACCEPTED_RISK,
                    ServerVulnerability::STATUS_IGNORED,
                ])->count(),
                'kev_catalog_size' => CisaKev::count(),
                'epss_scored_count' => Cve::whereNotNull('epss_score')->count(),
                'mirrors_ready_count' => OsvMirrorSync::where('status', 'ready')->count(),
            ]
        );
    }

    /**
     * Immediately invalidate cached dashboard KPIs & Cyber Risk Index so UI changes appear in real time.
     */
    public static function flush(): void
    {
        Cache::forget(self::KEY_DASHBOARD_KPIS);
        Cache::forget(self::KEY_RISK_INDEX_30D);
        Cache::forget(self::KEY_SIDEBAR_STATS);
    }
}
