<?php

namespace App\Console\Commands;

use App\Models\OsvAdvisory;
use App\Models\OsvAffectedPackage;
use App\Models\OsvMirrorSync;
use App\Models\Server;
use App\Services\CveMatcherService;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Throwable;
use ZipArchive;

class SyncOsvMirrorCommand extends Command
{
    protected $signature = 'app:sync-osv-mirror
                            {ecosystems?* : Ecosystem names to sync (e.g. Alpine:v3.19 Debian:12 Ubuntu:22.04:LTS). Defaults to active server ecosystems.}
                            {--force : Ignore cached ETag and force re-download}';

    protected $description = 'Download and index official OSV.dev ecosystem archives into PostgreSQL for 100% offline CVE matching.';

    public function handle(CveMatcherService $matcher): int
    {
        $ecosystems = $this->argument('ecosystems');

        if (empty($ecosystems)) {
            $ecosystems = Server::all()
                ->map(fn (Server $s) => $s->resolveOsvEcosystem())
                ->filter()
                ->unique()
                ->values()
                ->all();
        }

        if (empty($ecosystems)) {
            $this->warn('No ecosystems specified and no active servers with known OS found.');
            $this->line('Example: php artisan app:sync-osv-mirror Alpine:v3.19 Debian:12 Ubuntu:22.04:LTS');

            return self::SUCCESS;
        }

        $mirrorDir = storage_path('app/osv-mirror');
        if (! is_dir($mirrorDir)) {
            mkdir($mirrorDir, 0755, true);
        }

        $failed = false;

        foreach ($ecosystems as $ecosystem) {
            $ok = $this->syncEcosystem((string) $ecosystem, $mirrorDir, $matcher, (bool) $this->option('force'));
            if (! $ok) {
                $failed = true;
            }
        }

        return $failed ? self::FAILURE : self::SUCCESS;
    }

    protected function syncEcosystem(
        string $ecosystem,
        string $mirrorDir,
        CveMatcherService $matcher,
        bool $force
    ): bool {
        $baseUrl = rtrim((string) config('vpspatrol.osv.mirror_base_url', 'https://osv-vulnerabilities.storage.googleapis.com'), '/');
        $url = "{$baseUrl}/".rawurlencode($ecosystem).'/all.zip';
        $parentEcosystem = str_contains($ecosystem, ':') ? explode(':', $ecosystem, 2)[0] : null;
        $usedParentFallback = false;

        $syncRecord = OsvMirrorSync::firstOrCreate(
            ['ecosystem' => mb_substr($ecosystem, 0, 128)],
            ['status' => 'pending']
        );

        $this->info("Syncing OSV mirror for [{$ecosystem}] from {$url} ...");

        $zipPath = $mirrorDir.'/'.preg_replace('/[^A-Za-z0-9._-]/', '_', $ecosystem).'.zip';

        try {
            $headers = [];
            if (! $force && ! empty($syncRecord->etag)) {
                $headers['If-None-Match'] = $syncRecord->etag;
            }

            $response = Http::timeout(600)
                ->withHeaders($headers)
                ->withOptions(['sink' => $zipPath])
                ->get($url);

            // Automatic Parent-Archive Fallback on HTTP 404 (e.g. AlmaLinux:9 -> AlmaLinux/all.zip)
            if ($response->status() === 404 && $parentEcosystem !== null && $parentEcosystem !== '') {
                @unlink($zipPath);
                $fallbackUrl = "{$baseUrl}/".rawurlencode($parentEcosystem).'/all.zip';
                $this->warn("  -> HTTP 404 for [{$ecosystem}]. Falling back to parent archive [{$parentEcosystem}] ({$fallbackUrl}) ...");

                $response = Http::timeout(600)
                    ->withHeaders($headers)
                    ->withOptions(['sink' => $zipPath])
                    ->get($fallbackUrl);

                $url = $fallbackUrl;
                $usedParentFallback = true;
            }

            if ($response->status() === 304) {
                $this->info("  -> [{$ecosystem}] is already up to date (ETag unchanged).");
                $syncRecord->update(['status' => 'ready', 'synced_at' => now(), 'last_error' => null]);

                return true;
            }

            if ($response->failed()) {
                $msg = "HTTP {$response->status()} downloading {$url}";
                $this->error("  -> Failed: {$msg}");
                $syncRecord->update(['status' => 'failed', 'last_error' => $msg]);

                return false;
            }

            $syncRecord->update(['status' => 'syncing', 'last_error' => null]);

            $zip = new ZipArchive;
            if ($zip->open($zipPath) !== true) {
                throw new \RuntimeException("Unable to open downloaded ZIP archive: {$zipPath}");
            }

            $totalFiles = $zip->numFiles;
            $this->line("  -> Archive opened ({$totalFiles} entries). Indexing into PostgreSQL...");

            $advisoriesBatch = [];
            $affectedByOsvId = [];
            $advisoriesCount = 0;
            $affectedRowsCount = 0;
            $now = now();

            for ($i = 0; $i < $totalFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (! is_string($name) || ! str_ends_with($name, '.json')) {
                    continue;
                }

                $raw = $zip->getFromIndex($i);
                if (! is_string($raw) || $raw === '') {
                    continue;
                }

                $data = json_decode($raw, true);
                if (! is_array($data) || empty($data['id'])) {
                    continue;
                }

                $affectedRows = $this->extractAffectedRows($data, $ecosystem);

                // When indexing from a shared parent archive, skip advisories unrelated to the target version
                if ($usedParentFallback && empty($affectedRows)) {
                    continue;
                }

                $osvId = mb_substr((string) $data['id'], 0, 64);
                $primaryCveId = mb_substr((string) ($matcher->extractPrimaryCveId($data) ?? $osvId), 0, 64);
                $metrics = $matcher->extractOsvSeverityAndCvss($data);

                $advisoriesBatch[] = [
                    'osv_id' => $osvId,
                    'cve_id' => $primaryCveId,
                    'ecosystem_group' => mb_substr($ecosystem, 0, 128),
                    'summary' => isset($data['summary']) ? mb_substr((string) $data['summary'], 0, 2000) : null,
                    'description' => isset($data['details']) ? mb_substr((string) $data['details'], 0, 8000) : null,
                    'severity' => $metrics['severity'],
                    'cvss_score' => $metrics['score'],
                    'cvss_vector' => $metrics['vector'] ? mb_substr((string) $metrics['vector'], 0, 128) : null,
                    'cvss_version' => $metrics['version'] ? mb_substr((string) $metrics['version'], 0, 16) : null,
                    'aliases' => json_encode(array_values(array_unique(array_merge(
                        $data['aliases'] ?? [],
                        $data['upstream'] ?? []
                    )))),
                    'references' => json_encode(array_slice($data['references'] ?? [], 0, 5)),
                    'published_at' => $this->parseTimestamp($data['published'] ?? null),
                    'modified_at' => $this->parseTimestamp($data['modified'] ?? null),
                    'created_at' => $now,
                    'updated_at' => $now,
                ];

                if (! empty($affectedRows)) {
                    $affectedByOsvId[$osvId] = $affectedRows;
                }

                if (count($advisoriesBatch) >= 250) {
                    $affectedRowsCount += $this->flushBatch($advisoriesBatch, $affectedByOsvId, $now);
                    $advisoriesCount += count($advisoriesBatch);
                    $advisoriesBatch = [];
                    $affectedByOsvId = [];
                }
            }

            if (! empty($advisoriesBatch)) {
                $affectedRowsCount += $this->flushBatch($advisoriesBatch, $affectedByOsvId, $now);
                $advisoriesCount += count($advisoriesBatch);
            }

            $zip->close();
            @unlink($zipPath);

            $etag = $response->header('ETag') ?: null;
            $syncRecord->update([
                'etag' => $etag,
                'advisories_count' => $advisoriesCount,
                'affected_rows_count' => $affectedRowsCount,
                'status' => 'ready',
                'last_error' => null,
                'synced_at' => now(),
            ]);

            $this->info("  -> Done [{$ecosystem}]: {$advisoriesCount} advisories, {$affectedRowsCount} package rules indexed.");

            return true;
        } catch (Throwable $e) {
            @unlink($zipPath);
            $this->error("  -> Error syncing [{$ecosystem}]: {$e->getMessage()}");
            $syncRecord->update([
                'status' => 'failed',
                'last_error' => mb_substr($e->getMessage(), 0, 500),
            ]);

            return false;
        }
    }

    /**
     * Extract normalized (ecosystem, package_name, introduced, fixed, versions) tuples from an OSV JSON record.
     *
     * @param  array<string, mixed>  $data
     * @return array<int, array<string, mixed>>
     */
    protected function extractAffectedRows(array $data, string $targetEcosystem): array
    {
        $rows = [];
        $targetPrefix = strtolower(explode(':', $targetEcosystem)[0]);

        foreach ($data['affected'] ?? [] as $affected) {
            $pkg = $affected['package'] ?? [];
            $pkgName = trim((string) ($pkg['name'] ?? ''));
            $pkgEco = trim((string) ($pkg['ecosystem'] ?? ''));

            if ($pkgName === '' || $pkgEco === '') {
                continue;
            }

            // Only keep entries matching this ecosystem (exact or same distro family)
            if (str_contains($targetEcosystem, ':')) {
                if (strcasecmp($pkgEco, $targetEcosystem) !== 0) {
                    continue;
                }
            } elseif (! str_starts_with(strtolower($pkgEco), $targetPrefix)) {
                continue;
            }

            $safeEco = mb_substr($pkgEco, 0, 255);
            $safePkg = mb_substr($pkgName, 0, 255);

            $exactVersions = is_array($affected['versions'] ?? null) && ! empty($affected['versions'])
                ? array_values($affected['versions'])
                : null;

            $ranges = $affected['ranges'] ?? [];
            if (empty($ranges) && $exactVersions !== null) {
                $rows[] = [
                    'ecosystem' => $safeEco,
                    'package_name' => $safePkg,
                    'introduced_version' => null,
                    'fixed_version' => null,
                    'affected_versions' => json_encode($exactVersions),
                ];
                continue;
            }

            foreach ($ranges as $range) {
                $currentIntroduced = null;
                $emitted = false;

                foreach ($range['events'] ?? [] as $event) {
                    if (isset($event['introduced'])) {
                        $currentIntroduced = mb_substr((string) $event['introduced'], 0, 128);
                    } elseif (isset($event['fixed'])) {
                        $rows[] = [
                            'ecosystem' => $safeEco,
                            'package_name' => $safePkg,
                            'introduced_version' => $currentIntroduced ?? '0',
                            'fixed_version' => mb_substr((string) $event['fixed'], 0, 128),
                            'affected_versions' => $exactVersions ? json_encode($exactVersions) : null,
                        ];
                        $currentIntroduced = null;
                        $emitted = true;
                    }
                }

                if ($currentIntroduced !== null && ! $emitted) {
                    $rows[] = [
                        'ecosystem' => $safeEco,
                        'package_name' => $safePkg,
                        'introduced_version' => $currentIntroduced,
                        'fixed_version' => null,
                        'affected_versions' => $exactVersions ? json_encode($exactVersions) : null,
                    ];
                }
            }
        }

        return $rows;
    }

    /**
     * Upsert a batch of OSV advisories and replace their affected package rows atomically.
     *
     * @param  array<int, array<string, mixed>>  $advisoriesBatch
     * @param  array<string, array<int, array<string, mixed>>>  $affectedByOsvId
     */
    protected function flushBatch(array $advisoriesBatch, array $affectedByOsvId, mixed $now): int
    {
        return DB::transaction(function () use ($advisoriesBatch, $affectedByOsvId, $now): int {
            OsvAdvisory::upsert(
                $advisoriesBatch,
                ['osv_id'],
                [
                    'cve_id',
                    'ecosystem_group',
                    'summary',
                    'description',
                    'severity',
                    'cvss_score',
                    'cvss_vector',
                    'cvss_version',
                    'aliases',
                    'references',
                    'published_at',
                    'modified_at',
                    'updated_at',
                ]
            );

            $osvIds = array_column($advisoriesBatch, 'osv_id');
            $idMap = OsvAdvisory::whereIn('osv_id', $osvIds)->pluck('id', 'osv_id');

            OsvAffectedPackage::whereIn('osv_advisory_id', $idMap->values())->delete();

            $insertRows = [];
            foreach ($affectedByOsvId as $osvId => $rows) {
                $advisoryId = $idMap->get($osvId);
                if (! $advisoryId) {
                    continue;
                }

                foreach ($rows as $row) {
                    $insertRows[] = array_merge($row, [
                        'osv_advisory_id' => $advisoryId,
                        'created_at' => $now,
                        'updated_at' => $now,
                    ]);
                }
            }

            foreach (array_chunk($insertRows, 500) as $chunk) {
                OsvAffectedPackage::insert($chunk);
            }

            return count($insertRows);
        });
    }

    protected function parseTimestamp(?string $value): ?string
    {
        if (! $value) {
            return null;
        }

        try {
            return \Illuminate\Support\Carbon::parse($value)->toDateTimeString();
        } catch (Throwable) {
            return null;
        }
    }
}
