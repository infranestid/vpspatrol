<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\OsvMirrorSync;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Models\User;
use App\Services\CyberRiskIndexService;
use App\Services\FleetCacheService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Throwable;

class IntegrationApiController extends Controller
{
    /**
     * Public lightweight system health check for Docker, Kubernetes, and Uptime Kuma.
     */
    public function health(): JsonResponse
    {
        $dbOk = false;
        $dbLatencyMs = null;
        $cacheOk = false;
        $mirrorsReady = 0;

        try {
            $t0 = hrtime(true);
            DB::select('SELECT 1');
            $dbLatencyMs = round((hrtime(true) - $t0) / 1_000_000, 2);
            $dbOk = true;
            $mirrorsReady = OsvMirrorSync::where('status', 'ready')->count();
        } catch (Throwable) {
            $dbOk = false;
        }

        try {
            $probeKey = 'vpspatrol:health:probe';
            Cache::put($probeKey, 'ok', now()->addSeconds(10));
            $cacheOk = Cache::get($probeKey) === 'ok';
        } catch (Throwable) {
            $cacheOk = false;
        }

        $healthy = $dbOk && $cacheOk;

        return response()->json([
            'status' => $healthy ? 'ok' : 'degraded',
            'app' => config('app.name', 'VPSPatrol'),
            'edition' => config('vpspatrol.edition', 'selfhost'),
            'checks' => [
                'database' => ['ok' => $dbOk, 'latency_ms' => $dbLatencyMs],
                'cache' => ['ok' => $cacheOk, 'driver' => config('cache.default')],
            ],
            'osv_mirrors_ready' => $mirrorsReady,
            'timestamp' => now()->toIso8601String(),
        ], $healthy ? 200 : 503);
    }

    /**
     * Read-only fleet summary & Cyber Risk Index (for Grafana, Zabbix, Homepage, n8n).
     */
    public function summary(
        Request $request,
        FleetCacheService $fleetCache,
        CyberRiskIndexService $riskIndex
    ): JsonResponse {
        if ($denied = $this->ensureReadToken($request)) {
            return $denied;
        }

        return response()->json([
            'kpis' => $fleetCache->getDashboardKpis(),
            'cyber_risk_index' => $riskIndex->calculateCurrent(),
            'generated_at' => now()->toIso8601String(),
        ]);
    }

    /**
     * Read-only fleet server inventory with optional environment/tag/status filters.
     */
    public function servers(Request $request): JsonResponse
    {
        if ($denied = $this->ensureReadToken($request)) {
            return $denied;
        }

        $environment = strtolower(trim($request->string('environment', '')->toString()));
        $tag = strtolower(trim($request->string('tag', '')->toString()));
        $vulnerableOnly = $request->boolean('vulnerable_only', false);

        $servers = Server::query()
            ->when(in_array($environment, Server::ENVIRONMENTS, true), fn ($q) => $q->environment($environment))
            ->when($vulnerableOnly, fn ($q) => $q->vulnerable())
            ->orderByDesc('kev_count')
            ->orderByDesc('critical_count')
            ->orderBy('name')
            ->get()
            ->when($tag !== '', fn ($col) => $col->filter(fn (Server $s) => $s->hasTag($tag))->values())
            ->map(fn (Server $s): array => [
                'id' => $s->id,
                'uuid' => $s->uuid,
                'name' => $s->name,
                'environment' => $s->environment ?? 'production',
                'tags' => $s->tags ?? [],
                'hostname' => $s->hostname,
                'ip_address' => $s->ip_address,
                'os_distro' => $s->os_distro,
                'os_version' => $s->os_version,
                'kernel_version' => $s->kernel_version,
                'is_online' => $s->isOnline(),
                'is_vulnerable' => $s->isVulnerable(),
                'packages_count' => $s->packages_count,
                'vulnerabilities' => [
                    'kev' => $s->kev_count,
                    'critical' => $s->critical_count,
                    'high' => $s->high_count,
                    'medium' => $s->medium_count,
                    'low' => $s->low_count,
                ],
                'hygiene' => [
                    'reboot_required' => (bool) $s->reboot_required,
                    'firewall_active' => $s->firewall_active,
                    'ssh_root_login' => $s->ssh_root_login,
                ],
                'last_seen_at' => $s->last_seen_at?->toIso8601String(),
                'last_scanned_at' => $s->last_scanned_at?->toIso8601String(),
            ]);

        return response()->json([
            'count' => $servers->count(),
            'data' => $servers,
        ]);
    }

    /**
     * Read-only active vulnerabilities feed (filterable by severity, kev_only, server_id).
     */
    public function vulnerabilities(Request $request): JsonResponse
    {
        if ($denied = $this->ensureReadToken($request)) {
            return $denied;
        }

        $severity = strtoupper(trim($request->string('severity', '')->toString()));
        $kevOnly = $request->boolean('kev_only', false);
        $serverId = $request->integer('server_id') ?: null;
        $limit = max(1, min(500, $request->integer('limit', 100)));

        $rows = ServerVulnerability::activeRisk()
            ->with(['server:id,name,environment,hostname', 'cve'])
            ->when($serverId, fn ($q) => $q->where('server_id', $serverId))
            ->when($kevOnly, fn ($q) => $q->where('is_kev', true))
            ->when(
                in_array($severity, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], true),
                fn ($q) => $q->whereHas('cve', fn ($c) => $c->where('severity', $severity))
            )
            ->orderByDesc('is_kev')
            ->limit($limit)
            ->get()
            ->map(fn (ServerVulnerability $v): array => [
                'id' => $v->id,
                'server_id' => $v->server_id,
                'server_name' => $v->server?->name,
                'environment' => $v->server?->environment ?? 'production',
                'cve_id' => $v->cve?->cve_id,
                'severity' => $v->cve?->severity,
                'cvss_score' => $v->cve?->cvss_score,
                'epss_score' => $v->cve?->epss_score,
                'is_kev' => $v->is_kev,
                'kev_due_date' => $v->cve?->kev_due_date?->toDateString(),
                'package_name' => $v->package_name,
                'installed_version' => $v->installed_version,
                'fixed_version' => $v->fixed_version,
                'status' => $v->status,
                'detected_at' => $v->detected_at?->toIso8601String(),
            ]);

        return response()->json([
            'count' => $rows->count(),
            'data' => $rows,
        ]);
    }

    protected function ensureReadToken(Request $request): ?JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return response()->json([
                'message' => 'This endpoint requires a Personal API Token (User Sanctum token).',
            ], 403);
        }

        if (! $user->tokenCan('read') && ! $user->tokenCan('*')) {
            return response()->json([
                'message' => 'Token does not have the required read ability.',
            ], 403);
        }

        return null;
    }
}
