<?php

namespace App\Jobs;

use App\Models\Server;
use App\Models\ServerScan;
use App\Services\AlertDispatcherService;
use App\Services\CveMatcherService;
use App\Services\CyberRiskIndexService;
use App\Services\EpssEnrichmentService;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Queue\Middleware\RateLimited;
use Illuminate\Support\Facades\Log;
use Throwable;

class MatchServerCvesJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 5;

    public int $timeout = 300;

    public int $uniqueFor = 120;

    public function __construct(
        public readonly int $serverId
    ) {}

    public function uniqueId(): string
    {
        return "match-server-cves-{$this->serverId}";
    }

    /**
     * Throttle outbound OSV/NVD scans globally across all queue workers.
     *
     * @return array<int, object>
     */
    public function middleware(): array
    {
        return [
            (new RateLimited('osv-scanner'))->releaseAfter(15),
        ];
    }

    public function backoff(): array
    {
        return [15, 60, 180];
    }

    public function handle(
        CveMatcherService $matcher,
        AlertDispatcherService $alertDispatcher,
        CyberRiskIndexService $riskIndex,
        EpssEnrichmentService $epssService
    ): void {
        $server = Server::find($this->serverId);

        if (! $server) {
            return;
        }

        $startedAt = now();
        $startHr = hrtime(true);

        $server->update([
            'scan_status' => 'scanning',
            'last_scan_error' => null,
        ]);

        try {
            $summary = $matcher->matchForServer($server);

            // Best-effort EPSS enrichment for any newly discovered unscored CVEs
            try {
                $epssService->enrichUnscoredForServer($server);
            } catch (Throwable $epssEx) {
                Log::warning('Non-fatal EPSS enrichment error after scan', [
                    'server_id' => $server->id,
                    'error' => $epssEx->getMessage(),
                ]);
            }

            $server->update([
                'scan_status' => 'completed',
                'last_scanned_at' => now(),
                'last_scan_error' => null,
            ]);

            $server->refresh();
            $durationMs = (int) round((hrtime(true) - $startHr) / 1_000_000);

            ServerScan::create([
                'server_id' => $server->id,
                'status' => ServerScan::STATUS_COMPLETED,
                'match_mode' => (string) ($summary['mode'] ?? 'live_api'),
                'packages_count' => (int) ($summary['packages_checked'] ?? $server->packages_count),
                'total_active_vulns' => $server->totalOpenVulnerabilities(),
                'new_cves_count' => (int) ($summary['new_cves_count'] ?? 0),
                'resolved_cves_count' => (int) ($summary['resolved_cves_count'] ?? 0),
                'kev_count' => $server->kev_count,
                'critical_count' => $server->critical_count,
                'high_count' => $server->high_count,
                'medium_count' => $server->medium_count,
                'low_count' => $server->low_count,
                'duration_ms' => $durationMs,
                'started_at' => $startedAt,
                'completed_at' => now(),
            ]);

            // Update today's fleet Cyber Risk Index snapshot
            $riskIndex->recordDailySnapshot();

            // Dispatch anti-spam alerts for newly discovered Critical/KEV findings
            $alertsSent = $alertDispatcher->notifyServerFindings($server);

            Log::info('MatchServerCvesJob completed', [
                'server_id' => $server->id,
                'hostname' => $server->hostname,
                'summary' => $summary,
                'duration_ms' => $durationMs,
                'alerts_sent' => $alertsSent,
            ]);
        } catch (Throwable $e) {
            $durationMs = (int) round((hrtime(true) - $startHr) / 1_000_000);
            $errorMsg = str($e->getMessage())->limit(500)->toString();

            $server->update([
                'scan_status' => 'failed',
                'last_scan_error' => $errorMsg,
            ]);

            ServerScan::create([
                'server_id' => $server->id,
                'status' => ServerScan::STATUS_FAILED,
                'packages_count' => $server->packages_count,
                'total_active_vulns' => $server->totalOpenVulnerabilities(),
                'duration_ms' => $durationMs,
                'error_message' => $errorMsg,
                'started_at' => $startedAt,
                'completed_at' => now(),
            ]);

            Log::error('MatchServerCvesJob failed', [
                'server_id' => $server->id,
                'error' => $e->getMessage(),
            ]);

            throw $e;
        }
    }
}
