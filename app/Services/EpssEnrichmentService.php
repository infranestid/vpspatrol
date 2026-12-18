<?php

namespace App\Services;

use App\Models\Cve;
use App\Models\Server;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

class EpssEnrichmentService
{
    /**
     * Fetch EPSS (Exploit Prediction Scoring System) scores from FIRST.org in batches
     * of up to 100 CVE IDs per HTTP request and update the local `cves` table.
     *
     * @param  array<int, string>  $cveIds
     * @return array{requested: int, updated: int, failed_batches: int}
     */
    public function enrichCveIds(array $cveIds): array
    {
        $validIds = collect($cveIds)
            ->map(fn ($id) => strtoupper(trim((string) $id)))
            ->filter(fn (string $id) => (bool) preg_match('/^CVE-\d{4}-\d{4,7}$/', $id))
            ->unique()
            ->values();

        if ($validIds->isEmpty()) {
            return ['requested' => 0, 'updated' => 0, 'failed_batches' => 0];
        }

        $baseUrl = rtrim((string) config('vpspatrol.epss.base_url', 'https://api.first.org/data/v1/epss'), '/');
        $timeout = (int) config('vpspatrol.epss.timeout', 20);
        $batchSize = max(1, min(100, (int) config('vpspatrol.epss.batch_size', 100)));

        $updated = 0;
        $failedBatches = 0;

        foreach ($validIds->chunk($batchSize) as $chunk) {
            try {
                $response = Http::timeout($timeout)
                    ->acceptJson()
                    ->get($baseUrl, [
                        'cve' => $chunk->implode(','),
                    ]);

                if ($response->failed()) {
                    $failedBatches++;
                    Log::warning('FIRST.org EPSS API request failed', [
                        'status' => $response->status(),
                        'batch_count' => $chunk->count(),
                    ]);
                    continue;
                }

                $rows = $response->json('data', []);
                if (! is_array($rows)) {
                    continue;
                }

                $now = now();
                foreach ($rows as $row) {
                    if (! is_array($row) || empty($row['cve'])) {
                        continue;
                    }

                    $cveId = strtoupper(trim((string) $row['cve']));
                    $epss = isset($row['epss']) ? round((float) $row['epss'], 5) : null;
                    $percentile = isset($row['percentile']) ? round((float) $row['percentile'], 5) : null;

                    if ($epss === null) {
                        continue;
                    }

                    $affected = Cve::where('cve_id', $cveId)->update([
                        'epss_score' => $epss,
                        'epss_percentile' => $percentile,
                        'epss_scored_at' => $now,
                    ]);

                    if ($affected > 0) {
                        $updated += $affected;
                    }
                }
            } catch (Throwable $e) {
                $failedBatches++;
                Log::warning('FIRST.org EPSS API exception', [
                    'error' => $e->getMessage(),
                ]);
            }
        }

        if ($updated > 0) {
            FleetCacheService::flush();
        }

        return [
            'requested' => $validIds->count(),
            'updated' => $updated,
            'failed_batches' => $failedBatches,
        ];
    }

    /**
     * Enrich all unscored CVEs currently affecting a specific server (non-blocking helper).
     *
     * @return array{requested: int, updated: int, failed_batches: int}
     */
    public function enrichUnscoredForServer(Server $server): array
    {
        $cveIds = Cve::whereHas('serverVulnerabilities', fn ($q) => $q->where('server_id', $server->id)->notFixed())
            ->where('cve_id', 'like', 'CVE-%')
            ->whereNull('epss_scored_at')
            ->pluck('cve_id')
            ->all();

        return $this->enrichCveIds($cveIds);
    }

    /**
     * Sync EPSS scores for all stale or unscored CVEs in the local `cves` catalog.
     *
     * @return array{requested: int, updated: int, failed_batches: int}
     */
    public function syncAllStale(int $staleHours = 24, bool $forceAll = false): array
    {
        $query = Cve::where('cve_id', 'like', 'CVE-%');

        if (! $forceAll) {
            $query->where(function ($q) use ($staleHours): void {
                $q->whereNull('epss_scored_at')
                    ->orWhere('epss_scored_at', '<', now()->subHours($staleHours));
            });
        }

        $cveIds = $query->pluck('cve_id')->all();

        return $this->enrichCveIds($cveIds);
    }
}
