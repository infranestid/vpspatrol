<?php

namespace App\Services;

use App\Models\CisaKev;
use App\Models\Cve;
use App\Models\OsvAdvisory;
use App\Models\OsvAffectedPackage;
use App\Models\OsvMirrorSync;
use App\Models\Package;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class CveMatcherService
{
    public function __construct(
        protected PackageVersionComparator $versionComparator
    ) {}
    /**
     * Run full multi-source CVE matching pipeline for a server's current package snapshot:
     * 1. Query OSV.dev /v1/querybatch in parallel via Http::pool()
     * 2. Fetch full OSV advisory details for matched vulnerability IDs
     * 3. Cross-check instantaneously against local CISA KEV table
     * 4. Enrich CVE details & CVSS scores from NVD API 2.0 (cached in `cves`)
     * 5. Sync `server_vulnerabilities` and recalculate server counters
     */
    public function matchForServer(Server $server): array
    {
        $packages = $server->packages()->get();

        if ($packages->isEmpty()) {
            return [
                'packages_checked' => 0,
                'vulns_matched' => 0,
                'kev_matched' => 0,
            ];
        }

        $ecosystem = $server->resolveOsvEcosystem();
        if (! $ecosystem) {
            Log::warning('Unable to resolve OSV ecosystem for server', [
                'server_id' => $server->id,
                'os_distro' => $server->os_distro,
                'os_version' => $server->os_version,
            ]);

            return [
                'mode' => 'skipped',
                'packages_checked' => $packages->count(),
                'vulns_matched' => 0,
                'kev_matched' => 0,
                'warning' => 'Unsupported or unknown OS ecosystem',
            ];
        }

        // Offline-first check: use local PostgreSQL OSV mirror when available (0 external API calls!)
        // Check both exact ecosystem (e.g. Ubuntu:22.04:LTS) and parent ecosystem (e.g. Ubuntu)
        $matchMode = (string) config('vpspatrol.osv.match_mode', 'local_first');
        $mirrorCandidates = array_values(array_unique([$ecosystem, explode(':', $ecosystem)[0]]));
        $hasLocalMirror = $matchMode !== 'live_api'
            && OsvMirrorSync::whereIn('ecosystem', $mirrorCandidates)->where('status', 'ready')->exists();

        if ($hasLocalMirror) {
            return $this->matchForServerOffline($server, $packages, $ecosystem);
        }

        if ($matchMode === 'local_only') {
            Log::warning('Local OSV mirror not synced yet for ecosystem in local_only mode', [
                'server_id' => $server->id,
                'ecosystem' => $ecosystem,
            ]);

            return [
                'mode' => 'local_only_missing_mirror',
                'external_api_calls' => 0,
                'packages_checked' => $packages->count(),
                'vulns_matched' => 0,
                'kev_matched' => 0,
                'warning' => "Run: php artisan app:sync-osv-mirror {$ecosystem}",
            ];
        }

        // Step 1: Parallel batch query to OSV.dev (backed by global package-version cache)
        $batchResult = $this->queryOsvBatch($packages, $ecosystem);
        $packageOsvMatches = $batchResult['matches'];
        $pkgCacheHits = $batchResult['cache_hits'];
        $pkgCacheMisses = $batchResult['cache_misses'];

        // Collect all unique OSV IDs found across all packages
        $osvIds = collect($packageOsvMatches)
            ->flatMap(fn (array $item) => $item['osv_ids'])
            ->unique()
            ->values();

        if ($osvIds->isEmpty()) {
            $resolvedCount = $this->resolveRemovedVulnerabilities($server, []);
            $server->recalculateVulnerabilityCounters();

            return [
                'mode' => 'live_api',
                'packages_checked' => $packages->count(),
                'pkg_cache_hits' => $pkgCacheHits,
                'pkg_cache_misses' => $pkgCacheMisses,
                'vulns_matched' => 0,
                'new_cves_count' => 0,
                'resolved_cves_count' => $resolvedCount,
                'kev_matched' => 0,
            ];
        }

        // Step 2: Fetch full OSV vulnerability advisories (backed by global advisory cache)
        $advisoryResult = $this->fetchOsvDetails($osvIds);
        $osvDetails = $advisoryResult['details'];
        $advisoryCacheHits = $advisoryResult['cache_hits'];
        $advisoryCacheMisses = $advisoryResult['cache_misses'];

        // Step 3: Load local CISA KEV lookup map for O(1) checking
        $candidateCveIds = $osvDetails
            ->map(fn (array $vuln) => $this->extractPrimaryCveId($vuln))
            ->filter()
            ->unique()
            ->values();

        $kevMap = CisaKev::whereIn('cve_id', $candidateCveIds)
            ->get()
            ->keyBy('cve_id');

        // Step 4: Upsert CVEs, enrich from NVD if needed, and sync server_vulnerabilities
        $activeVulnIds = [];
        $newCvesCount = 0;
        $kevMatched = 0;
        $nvdCallsThisRun = 0;
        $maxNvdCallsPerRun = empty(config('vpspatrol.nvd.api_key')) ? 5 : 100;

        foreach ($packageOsvMatches as $match) {
            /** @var Package $package */
            $package = $match['package'];

            foreach ($match['osv_ids'] as $osvId) {
                $advisory = $osvDetails->get($osvId);
                if (! $advisory) {
                    continue;
                }

                $cve = $this->upsertCveFromOsv($advisory, $kevMap);

                if ($cve->needsNvdEnrichment() && $nvdCallsThisRun < $maxNvdCallsPerRun) {
                    $this->enrichFromNvd($cve);
                    $nvdCallsThisRun++;
                }

                $fixedVersion = $this->extractFixedVersion(
                    $advisory,
                    $package->name,
                    $package->source_package,
                    $ecosystem
                );

                [$serverVuln, $isNew] = $this->upsertServerVulnerability(
                    $server,
                    $cve,
                    $package,
                    $fixedVersion,
                    [
                        'osv_id' => $osvId,
                        'ecosystem' => $ecosystem,
                    ]
                );

                $activeVulnIds[] = $serverVuln->id;
                if ($isNew) {
                    $newCvesCount++;
                }

                if ($cve->is_kev) {
                    $kevMatched++;
                }
            }
        }

        // Step 5: Mark previously open vulnerabilities that are no longer present as fixed
        $resolvedCount = $this->resolveRemovedVulnerabilities($server, $activeVulnIds);
        $server->recalculateVulnerabilityCounters();

        $summary = [
            'mode' => 'live_api',
            'packages_checked' => $packages->count(),
            'pkg_cache_hits' => $pkgCacheHits,
            'pkg_cache_misses' => $pkgCacheMisses,
            'advisory_cache_hits' => $advisoryCacheHits,
            'advisory_cache_misses' => $advisoryCacheMisses,
            'vulns_matched' => count($activeVulnIds),
            'new_cves_count' => $newCvesCount,
            'resolved_cves_count' => $resolvedCount,
            'kev_matched' => $kevMatched,
        ];

        $server->update([
            'metadata' => array_merge($server->metadata ?? [], [
                'last_scan_stats' => $summary,
            ]),
        ]);

        return $summary;
    }

    /**
     * Send batched package queries to OSV.dev API in parallel using Laravel Http::pool(),
     * checking the global (ecosystem, package, version) cache first to avoid redundant API hits.
     *
     * @param  Collection<int, Package>  $packages
     * @return array{
     *     matches: array<int, array{package: Package, osv_ids: array<int, string>}>,
     *     cache_hits: int,
     *     cache_misses: int
     * }
     */
    public function queryOsvBatch(Collection $packages, string $ecosystem): array
    {
        $ttl = now()->addHours(max(1, (int) config('vpspatrol.osv.cache_ttl_hours', 6)));

        // Build global cache keys per (ecosystem, source_or_name, version)
        $keyByPkgId = [];
        foreach ($packages as $pkg) {
            $pkgEcosystem = $pkg->ecosystem ?: $ecosystem;
            $pkgName = $pkg->source_package ?: $pkg->name;
            $keyByPkgId[$pkg->id] = 'vpspatrol:osv:pkg:v1:'.sha1("{$pkgEcosystem}|{$pkgName}|{$pkg->version}");
        }

        $uniqueKeys = array_values(array_unique(array_values($keyByPkgId)));
        $cachedValues = ! empty($uniqueKeys) ? Cache::many($uniqueKeys) : [];

        $matches = [];
        $missedPackages = collect();
        $cacheHits = 0;

        foreach ($packages as $pkg) {
            $cacheKey = $keyByPkgId[$pkg->id];
            $cached = $cachedValues[$cacheKey] ?? null;

            if (is_array($cached)) {
                $cacheHits++;
                if (! empty($cached)) {
                    $matches[] = [
                        'package' => $pkg,
                        'osv_ids' => $cached,
                    ];
                }
            } else {
                $missedPackages->push($pkg);
            }
        }

        $cacheMisses = $missedPackages->count();

        if ($missedPackages->isEmpty()) {
            return [
                'matches' => $matches,
                'cache_hits' => $cacheHits,
                'cache_misses' => 0,
            ];
        }

        $baseUrl = rtrim((string) config('vpspatrol.osv.base_url'), '/');
        $batchSize = max(1, (int) config('vpspatrol.osv.batch_size', 100));
        $concurrency = max(1, (int) config('vpspatrol.osv.pool_concurrency', 5));
        $timeout = (int) config('vpspatrol.osv.timeout', 20);

        $chunks = $missedPackages->values()->chunk($batchSize)->values();

        foreach ($chunks->chunk($concurrency) as $poolGroup) {
            /** @var array<int|string, Response> $responses */
            $responses = Http::pool(function (Pool $pool) use ($poolGroup, $baseUrl, $ecosystem, $timeout): void {
                foreach ($poolGroup as $chunkIndex => $packageChunk) {
                    $queries = $packageChunk->map(fn (Package $pkg): array => [
                        'version' => $pkg->version,
                        'package' => [
                            'name' => $pkg->source_package ?: $pkg->name,
                            'ecosystem' => $pkg->ecosystem ?: $ecosystem,
                        ],
                    ])->values()->all();

                    $pool->as((string) $chunkIndex)
                        ->timeout($timeout)
                        ->retry(2, 250)
                        ->acceptJson()
                        ->post("{$baseUrl}/querybatch", [
                            'queries' => $queries,
                        ]);
                }
            });

            foreach ($poolGroup as $chunkIndex => $packageChunk) {
                $response = $responses[(string) $chunkIndex] ?? null;

                if (! $response instanceof Response || $response->failed()) {
                    Log::warning('OSV querybatch request failed', [
                        'chunk_index' => $chunkIndex,
                        'status' => $response instanceof Response ? $response->status() : 'exception',
                    ]);
                    continue;
                }

                $results = $response->json('results', []);
                $chunkList = $packageChunk->values();
                $toCache = [];

                foreach ($chunkList as $idx => $pkg) {
                    $vulns = $results[$idx]['vulns'] ?? [];
                    $osvIds = collect($vulns)
                        ->pluck('id')
                        ->filter()
                        ->unique()
                        ->values()
                        ->all();

                    // Cache both vulnerable results and clean ([]) results globally
                    $toCache[$keyByPkgId[$pkg->id]] = $osvIds;

                    if (! empty($osvIds)) {
                        $matches[] = [
                            'package' => $pkg,
                            'osv_ids' => $osvIds,
                        ];
                    }
                }

                if (! empty($toCache)) {
                    Cache::putMany($toCache, $ttl);
                }
            }
        }

        return [
            'matches' => $matches,
            'cache_hits' => $cacheHits,
            'cache_misses' => $cacheMisses,
        ];
    }

    /**
     * Fetch full OSV advisory payloads concurrently via Http::pool(),
     * backed by a global cache per OSV ID.
     *
     * @param  Collection<int, string>  $osvIds
     * @return array{
     *     details: Collection<string, array<string, mixed>>,
     *     cache_hits: int,
     *     cache_misses: int
     * }
     */
    public function fetchOsvDetails(Collection $osvIds): array
    {
        $ttl = now()->addHours(max(1, (int) config('vpspatrol.osv.advisory_cache_ttl_hours', 12)));

        $keyByOsvId = $osvIds->mapWithKeys(fn (string $id) => [
            $id => "vpspatrol:osv:vuln:v1:{$id}",
        ]);

        $cachedValues = Cache::many($keyByOsvId->values()->all());
        $details = collect();
        $missedIds = collect();
        $cacheHits = 0;

        foreach ($osvIds as $osvId) {
            $cached = $cachedValues[$keyByOsvId[$osvId]] ?? null;
            if (is_array($cached)) {
                $details->put($osvId, $cached);
                $cacheHits++;
            } else {
                $missedIds->push($osvId);
            }
        }

        $cacheMisses = $missedIds->count();

        if ($missedIds->isEmpty()) {
            return [
                'details' => $details,
                'cache_hits' => $cacheHits,
                'cache_misses' => 0,
            ];
        }

        $baseUrl = rtrim((string) config('vpspatrol.osv.base_url'), '/');
        $concurrency = max(1, (int) config('vpspatrol.osv.pool_concurrency', 5));
        $timeout = (int) config('vpspatrol.osv.timeout', 20);

        foreach ($missedIds->chunk($concurrency) as $idBatch) {
            $responses = Http::pool(function (Pool $pool) use ($idBatch, $baseUrl, $timeout): void {
                foreach ($idBatch as $osvId) {
                    $pool->as($osvId)
                        ->timeout($timeout)
                        ->acceptJson()
                        ->get("{$baseUrl}/vulns/{$osvId}");
                }
            });

            $toCache = [];
            foreach ($idBatch as $osvId) {
                $response = $responses[$osvId] ?? null;
                if ($response instanceof Response && $response->successful()) {
                    $payload = $response->json();
                    if (is_array($payload)) {
                        $details->put($osvId, $payload);
                        $toCache[$keyByOsvId[$osvId]] = $payload;
                    }
                }
            }

            if (! empty($toCache)) {
                Cache::putMany($toCache, $ttl);
            }
        }

        return [
            'details' => $details,
            'cache_hits' => $cacheHits,
            'cache_misses' => $cacheMisses,
        ];
    }

    /**
     * Enrich a cached CVE record with authoritative CVSS v3.1/v4.0 metrics and description from NVD API 2.0.
     */
    public function enrichFromNvd(Cve $cve): Cve
    {
        if (! str_starts_with($cve->cve_id, 'CVE-')) {
            return $cve;
        }

        $baseUrl = rtrim((string) config('vpspatrol.nvd.base_url'), '/');
        $apiKey = config('vpspatrol.nvd.api_key');
        $timeout = (int) config('vpspatrol.nvd.timeout', 20);

        try {
            $request = Http::timeout($timeout)->acceptJson();

            if (! empty($apiKey)) {
                $request = $request->withHeaders(['apiKey' => $apiKey]);
            }

            $response = $request->get($baseUrl, [
                'cveId' => $cve->cve_id,
            ]);

            if ($response->failed()) {
                Log::warning('NVD API 2.0 enrichment failed, falling back to CVE.org API', [
                    'cve_id' => $cve->cve_id,
                    'status' => $response->status(),
                ]);

                return $this->enrichFromCveOrg($cve);
            }

            $nvdCve = $response->json('vulnerabilities.0.cve');
            if (! is_array($nvdCve)) {
                return $this->enrichFromCveOrg($cve);
            }

            $metrics = $this->extractNvdCvssMetrics($nvdCve['metrics'] ?? []);
            $description = collect($nvdCve['descriptions'] ?? [])
                ->firstWhere('lang', 'en')['value'] ?? $cve->description;

            $cve->update([
                'description' => $description,
                'cvss_score' => $metrics['score'] ?? $cve->cvss_score,
                'cvss_vector' => $metrics['vector'] ?? $cve->cvss_vector,
                'cvss_version' => $metrics['version'] ?? $cve->cvss_version,
                'severity' => $metrics['severity'] ?? Cve::severityFromCvss($metrics['score'] ?? $cve->cvss_score),
                'published_at' => $nvdCve['published'] ?? $cve->published_at,
                'modified_at' => $nvdCve['lastModified'] ?? $cve->modified_at,
                'nvd_enriched_at' => now(),
            ]);

            // If NVD has not yet scored this CVE (NVD backlog), enrich from CVE.org CNA record
            if ($cve->cvss_score === null) {
                $this->enrichFromCveOrg($cve);
            }
        } catch (\Throwable $e) {
            Log::warning('NVD API 2.0 enrichment exception, falling back to CVE.org API', [
                'cve_id' => $cve->cve_id,
                'error' => $e->getMessage(),
            ]);

            $this->enrichFromCveOrg($cve);
        }

        return $cve;
    }

    /**
     * Enrich a CVE record directly from the official CVE.org CVE Services API (JSON 5.x).
     * Useful when NVD is rate-limited or still has a scoring backlog on newly published CVEs.
     */
    public function enrichFromCveOrg(Cve $cve): Cve
    {
        if (! str_starts_with($cve->cve_id, 'CVE-')) {
            return $cve;
        }

        $baseUrl = rtrim((string) config('vpspatrol.cve_org.base_url', 'https://cveawg.mitre.org/api/cve'), '/');
        $timeout = (int) config('vpspatrol.cve_org.timeout', 15);

        try {
            $response = Http::timeout($timeout)
                ->acceptJson()
                ->get("{$baseUrl}/{$cve->cve_id}");

            if ($response->failed()) {
                return $cve;
            }

            $payload = $response->json();
            if (! is_array($payload)) {
                return $cve;
            }

            $cna = $payload['containers']['cna'] ?? [];
            $adpList = $payload['containers']['adp'] ?? [];

            $description = collect($cna['descriptions'] ?? [])
                ->first(fn ($d) => is_array($d) && str_starts_with(strtolower((string) ($d['lang'] ?? '')), 'en'))['value']
                ?? $cve->description;

            // Collect CVSS metrics from CNA first, then ADP (CISA-ADP / Vulnrichment)
            $metricSources = array_merge(
                is_array($cna['metrics'] ?? null) ? $cna['metrics'] : [],
                collect($adpList)->flatMap(fn ($a) => is_array($a['metrics'] ?? null) ? $a['metrics'] : [])->all()
            );

            $metrics = $this->extractCveOrgCvssMetrics($metricSources);
            $meta = $payload['cveMetadata'] ?? [];

            $cve->update([
                'summary' => $cna['title'] ?? $cve->summary,
                'description' => $description,
                'cvss_score' => $metrics['score'] ?? $cve->cvss_score,
                'cvss_vector' => $metrics['vector'] ?? $cve->cvss_vector,
                'cvss_version' => $metrics['version'] ?? $cve->cvss_version,
                'severity' => $metrics['severity'] ?? Cve::severityFromCvss($metrics['score'] ?? $cve->cvss_score),
                'published_at' => $meta['datePublished'] ?? $cve->published_at,
                'modified_at' => $meta['dateUpdated'] ?? $cve->modified_at,
                'nvd_enriched_at' => now(),
            ]);
        } catch (\Throwable $e) {
            Log::warning('CVE.org API enrichment exception', [
                'cve_id' => $cve->cve_id,
                'error' => $e->getMessage(),
            ]);
        }

        return $cve;
    }

    /**
     * Extract highest-priority CVSS v4.0/v3.1/v3.0 score from CVE.org JSON 5.x metrics array.
     *
     * @param  array<int, array<string, mixed>>  $metricEntries
     * @return array{score: ?float, vector: ?string, version: ?string, severity: ?string}
     */
    protected function extractCveOrgCvssMetrics(array $metricEntries): array
    {
        $keys = [
            ['key' => 'cvssV4_0', 'version' => '4.0'],
            ['key' => 'cvssV3_1', 'version' => '3.1'],
            ['key' => 'cvssV3_0', 'version' => '3.0'],
        ];

        foreach ($keys as $candidate) {
            foreach ($metricEntries as $entry) {
                if (! is_array($entry) || ! isset($entry[$candidate['key']]) || ! is_array($entry[$candidate['key']])) {
                    continue;
                }

                $cvss = $entry[$candidate['key']];
                $score = isset($cvss['baseScore']) ? (float) $cvss['baseScore'] : null;
                $severity = strtoupper((string) ($cvss['baseSeverity'] ?? ''));

                if ($score !== null) {
                    return [
                        'score' => $score,
                        'vector' => $cvss['vectorString'] ?? null,
                        'version' => $cvss['version'] ?? $candidate['version'],
                        'severity' => $severity !== '' ? $severity : Cve::severityFromCvss($score),
                    ];
                }
            }
        }

        return ['score' => null, 'vector' => null, 'version' => null, 'severity' => null];
    }

    /**
     * Create or update a local `cves` cache entry from an OSV advisory + local CISA KEV map.
     *
     * @param  array<string, mixed>  $advisory
     * @param  Collection<string, CisaKev>  $kevMap
     */
    protected function upsertCveFromOsv(array $advisory, Collection $kevMap): Cve
    {
        $osvId = (string) ($advisory['id'] ?? '');
        $primaryCveId = $this->extractPrimaryCveId($advisory) ?? $osvId;
        $kev = $kevMap->get($primaryCveId);

        $osvMetrics = $this->extractOsvSeverityAndCvss($advisory);
        $severity = $osvMetrics['severity'];

        $attributes = [
            'osv_id' => $osvId,
            'aliases' => array_values(array_unique(array_merge(
                $advisory['aliases'] ?? [],
                $advisory['upstream'] ?? []
            ))),
            'summary' => $advisory['summary'] ?? null,
            'references' => $advisory['references'] ?? [],
            'is_kev' => $kev !== null,
            'kev_added_date' => $kev?->date_added,
            'kev_due_date' => $kev?->due_date,
            'kev_ransomware_use' => $kev?->known_ransomware_campaign_use,
        ];

        $existing = Cve::where('cve_id', $primaryCveId)->first();

        if ($existing) {
            if (empty($existing->description) && ! empty($advisory['details'])) {
                $attributes['description'] = $advisory['details'];
            }
            if ($existing->cvss_score === null && $osvMetrics['score'] !== null) {
                $attributes['cvss_score'] = $osvMetrics['score'];
                $attributes['cvss_vector'] = $osvMetrics['vector'];
                $attributes['cvss_version'] = $osvMetrics['version'];
            }
            if ($existing->severity === Cve::SEVERITY_UNKNOWN && $severity !== Cve::SEVERITY_UNKNOWN) {
                $attributes['severity'] = $severity;
            }

            $existing->update($attributes);

            return $existing;
        }

        return Cve::create(array_merge($attributes, [
            'cve_id' => $primaryCveId,
            'description' => $advisory['details'] ?? null,
            'severity' => $severity,
            'cvss_score' => $osvMetrics['score'],
            'cvss_vector' => $osvMetrics['vector'],
            'cvss_version' => $osvMetrics['version'],
            'published_at' => $advisory['published'] ?? null,
            'modified_at' => $advisory['modified'] ?? null,
        ]));
    }

    /**
     * 100% Offline CVE matching against the local PostgreSQL OSV mirror + local CISA KEV table.
     * Makes ZERO external HTTP requests and completes in milliseconds per server.
     *
     * @param  Collection<int, Package>  $packages
     */
    public function matchForServerOffline(Server $server, Collection $packages, string $ecosystem): array
    {
        $candidateNames = $packages
            ->flatMap(fn (Package $p) => array_filter([$p->name, $p->source_package]))
            ->unique()
            ->values();

        if ($candidateNames->isEmpty()) {
            $this->resolveRemovedVulnerabilities($server, []);
            $server->recalculateVulnerabilityCounters();

            return [
                'mode' => 'local_mirror',
                'external_api_calls' => 0,
                'packages_checked' => $packages->count(),
                'vulns_matched' => 0,
                'kev_matched' => 0,
            ];
        }

        // Single indexed PostgreSQL lookup for all candidate packages in this ecosystem
        $rules = OsvAffectedPackage::with('advisory')
            ->where(function ($q) use ($ecosystem): void {
                if (str_contains($ecosystem, ':')) {
                    $q->where('ecosystem', $ecosystem);
                } else {
                    $q->where('ecosystem', $ecosystem)
                        ->orWhere('ecosystem', 'like', "{$ecosystem}:%");
                }
            })
            ->whereIn('package_name', $candidateNames)
            ->get();

        $rulesByPkg = $rules->groupBy(fn (OsvAffectedPackage $r) => strtolower($r->package_name));

        // Match each installed package against local OSV affected version ranges
        $matchedPairs = [];
        foreach ($packages as $pkg) {
            $lookupKeys = array_unique(array_filter([
                strtolower($pkg->name),
                $pkg->source_package ? strtolower($pkg->source_package) : null,
            ]));

            foreach ($lookupKeys as $key) {
                foreach ($rulesByPkg->get($key, []) as $rule) {
                    /** @var OsvAffectedPackage $rule */
                    if (! $rule->advisory) {
                        continue;
                    }

                    $isAffected = $this->versionComparator->isAffected(
                        $pkg->version,
                        $rule->introduced_version,
                        $rule->fixed_version,
                        $rule->affected_versions
                    );

                    if ($isAffected) {
                        $dedupKey = "{$pkg->id}|{$rule->advisory->cve_id}";
                        if (! isset($matchedPairs[$dedupKey])) {
                            $matchedPairs[$dedupKey] = [
                                'package' => $pkg,
                                'advisory' => $rule->advisory,
                                'fixed_version' => $rule->fixed_version,
                            ];
                        }
                    }
                }
            }
        }

        if (empty($matchedPairs)) {
            $resolvedCount = $this->resolveRemovedVulnerabilities($server, []);
            $server->recalculateVulnerabilityCounters();

            $summary = [
                'mode' => 'local_mirror',
                'external_api_calls' => 0,
                'packages_checked' => $packages->count(),
                'vulns_matched' => 0,
                'new_cves_count' => 0,
                'resolved_cves_count' => $resolvedCount,
                'kev_matched' => 0,
            ];

            $server->update([
                'metadata' => array_merge($server->metadata ?? [], ['last_scan_stats' => $summary]),
            ]);

            return $summary;
        }

        // Instant O(1) lookup against local CISA KEV table
        $cveIds = collect($matchedPairs)
            ->map(fn (array $pair) => $pair['advisory']->cve_id)
            ->unique()
            ->values();

        $kevMap = CisaKev::whereIn('cve_id', $cveIds)->get()->keyBy('cve_id');
        $existingCves = Cve::whereIn('cve_id', $cveIds)->get()->keyBy('cve_id');

        $activeVulnIds = [];
        $newCvesCount = 0;
        $kevMatched = 0;

        foreach ($matchedPairs as $pair) {
            /** @var Package $package */
            $package = $pair['package'];
            /** @var OsvAdvisory $advisory */
            $advisory = $pair['advisory'];
            $kev = $kevMap->get($advisory->cve_id);

            $cve = $existingCves->get($advisory->cve_id);
            if (! $cve) {
                $cve = Cve::create([
                    'cve_id' => $advisory->cve_id,
                    'osv_id' => $advisory->osv_id,
                    'aliases' => $advisory->aliases ?? [],
                    'summary' => $advisory->summary,
                    'description' => $advisory->description,
                    'severity' => $advisory->severity,
                    'cvss_score' => $advisory->cvss_score,
                    'cvss_vector' => $advisory->cvss_vector,
                    'cvss_version' => $advisory->cvss_version,
                    'is_kev' => $kev !== null,
                    'kev_added_date' => $kev?->date_added,
                    'kev_due_date' => $kev?->due_date,
                    'kev_ransomware_use' => $kev?->known_ransomware_campaign_use,
                    'references' => $advisory->references ?? [],
                    'published_at' => $advisory->published_at,
                    'modified_at' => $advisory->modified_at,
                ]);
                $existingCves->put($cve->cve_id, $cve);
            } elseif ($kev !== null && ! $cve->is_kev) {
                $cve->update([
                    'is_kev' => true,
                    'kev_added_date' => $kev->date_added,
                    'kev_due_date' => $kev->due_date,
                    'kev_ransomware_use' => $kev->known_ransomware_campaign_use,
                ]);
            }

            [$serverVuln, $isNew] = $this->upsertServerVulnerability(
                $server,
                $cve,
                $package,
                $pair['fixed_version'],
                [
                    'osv_id' => $advisory->osv_id,
                    'ecosystem' => $ecosystem,
                    'source' => 'local_mirror',
                ]
            );

            $activeVulnIds[] = $serverVuln->id;
            if ($isNew) {
                $newCvesCount++;
            }
            if ($cve->is_kev) {
                $kevMatched++;
            }
        }

        $resolvedCount = $this->resolveRemovedVulnerabilities($server, $activeVulnIds);
        $server->recalculateVulnerabilityCounters();

        $summary = [
            'mode' => 'local_mirror',
            'external_api_calls' => 0,
            'packages_checked' => $packages->count(),
            'vulns_matched' => count($activeVulnIds),
            'new_cves_count' => $newCvesCount,
            'resolved_cves_count' => $resolvedCount,
            'kev_matched' => $kevMatched,
        ];

        $server->update([
            'metadata' => array_merge($server->metadata ?? [], ['last_scan_stats' => $summary]),
        ]);

        return $summary;
    }

    /**
     * Extract canonical CVE-YYYY-NNNNN ID from OSV id, upstream, aliases, or prefixed distro IDs.
     *
     * @param  array<string, mixed>  $advisory
     */
    public function extractPrimaryCveId(array $advisory): ?string
    {
        $id = (string) ($advisory['id'] ?? '');
        if (str_starts_with($id, 'CVE-')) {
            return $id;
        }

        foreach (array_merge($advisory['upstream'] ?? [], $advisory['aliases'] ?? []) as $candidate) {
            if (is_string($candidate) && preg_match('/^(CVE-\d{4}-\d{4,7})$/i', $candidate, $m)) {
                return strtoupper($m[1]);
            }
        }

        // Handle distro-prefixed IDs like UBUNTU-CVE-2023-38545 or DEBIAN-CVE-2023-38545
        if (preg_match('/(CVE-\d{4}-\d{4,7})/i', $id, $m)) {
            return strtoupper($m[1]);
        }

        return $id !== '' ? $id : null;
    }

    /**
     * Extract severity & CVSS v3.x numeric base score directly from OSV advisory metadata.
     *
     * @param  array<string, mixed>  $advisory
     * @return array{severity: string, score: ?float, vector: ?string, version: ?string}
     */
    public function extractOsvSeverityAndCvss(array $advisory): array
    {
        $score = null;
        $vector = null;
        $version = null;
        $labelSeverity = null;

        foreach ($advisory['severity'] ?? [] as $entry) {
            $type = strtoupper((string) ($entry['type'] ?? ''));
            $rawScore = trim((string) ($entry['score'] ?? ''));

            if ($type === 'CVSS_V3' && str_starts_with($rawScore, 'CVSS:3.')) {
                $computed = $this->calculateCvss3BaseScore($rawScore);
                if ($computed !== null && ($score === null || ($entry['source'] ?? '') === 'NVD')) {
                    $score = $computed;
                    $vector = $rawScore;
                    $version = str_starts_with($rawScore, 'CVSS:3.1') ? '3.1' : '3.0';
                }
            } elseif (in_array(strtoupper($rawScore), ['CRITICAL', 'HIGH', 'MEDIUM', 'MODERATE', 'LOW', 'NEGLIGIBLE'], true)) {
                $labelSeverity = strtoupper($rawScore);
            }
        }

        if ($labelSeverity === null) {
            $dbSev = strtoupper((string) ($advisory['database_specific']['severity'] ?? ''));
            if ($dbSev !== '') {
                $labelSeverity = $dbSev;
            }
        }

        $normalizedLabel = match ($labelSeverity) {
            'CRITICAL' => Cve::SEVERITY_CRITICAL,
            'HIGH' => Cve::SEVERITY_HIGH,
            'MEDIUM', 'MODERATE' => Cve::SEVERITY_MEDIUM,
            'LOW', 'NEGLIGIBLE' => Cve::SEVERITY_LOW,
            default => Cve::SEVERITY_UNKNOWN,
        };

        $severity = $score !== null ? Cve::severityFromCvss($score) : $normalizedLabel;

        return [
            'severity' => $severity,
            'score' => $score,
            'vector' => $vector,
            'version' => $version,
        ];
    }

    /**
     * Compute CVSS v3.0 / v3.1 Base Score locally from a standard CVSS vector string.
     */
    protected function calculateCvss3BaseScore(string $vector): ?float
    {
        $metrics = [];
        foreach (explode('/', $vector) as $part) {
            if (str_contains($part, ':')) {
                [$k, $v] = explode(':', $part, 2);
                $metrics[$k] = $v;
            }
        }

        $required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
        foreach ($required as $key) {
            if (! isset($metrics[$key])) {
                return null;
            }
        }

        $scopeChanged = $metrics['S'] === 'C';

        $av = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.20][$metrics['AV']] ?? null;
        $ac = ['L' => 0.77, 'H' => 0.44][$metrics['AC']] ?? null;
        $pr = ($scopeChanged
            ? ['N' => 0.85, 'L' => 0.68, 'H' => 0.50]
            : ['N' => 0.85, 'L' => 0.62, 'H' => 0.27])[$metrics['PR']] ?? null;
        $ui = ['N' => 0.85, 'R' => 0.62][$metrics['UI']] ?? null;
        $c = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0][$metrics['C']] ?? null;
        $i = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0][$metrics['I']] ?? null;
        $a = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0][$metrics['A']] ?? null;

        if ($av === null || $ac === null || $pr === null || $ui === null || $c === null || $i === null || $a === null) {
            return null;
        }

        $iss = 1 - ((1 - $c) * (1 - $i) * (1 - $a));
        $impact = $scopeChanged
            ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15)
            : 6.42 * $iss;

        if ($impact <= 0) {
            return 0.0;
        }

        $exploitability = 8.22 * $av * $ac * $pr * $ui;
        $raw = $scopeChanged
            ? min(1.08 * ($impact + $exploitability), 10.0)
            : min($impact + $exploitability, 10.0);

        return ceil($raw * 10) / 10;
    }

    /**
     * Extract fixed package version from OSV `affected[].ranges[].events[].fixed`
     * or Ubuntu `ecosystem_specific.binaries[]`.
     *
     * @param  array<string, mixed>  $advisory
     */
    protected function extractFixedVersion(
        array $advisory,
        string $packageName,
        ?string $sourcePackage,
        string $ecosystem
    ): ?string {
        $ecosystemPrefix = strtolower(explode(':', $ecosystem)[0]);

        foreach ($advisory['affected'] ?? [] as $affected) {
            $pkg = $affected['package'] ?? [];
            $pkgName = (string) ($pkg['name'] ?? '');
            $pkgEcosystem = (string) ($pkg['ecosystem'] ?? '');

            $nameMatches = $pkgName === ''
                || strcasecmp($pkgName, $packageName) === 0
                || ($sourcePackage !== null && strcasecmp($pkgName, $sourcePackage) === 0);

            if (! $nameMatches) {
                continue;
            }

            if ($pkgEcosystem !== '' && ! str_starts_with(strtolower($pkgEcosystem), $ecosystemPrefix)) {
                continue;
            }

            // Prefer exact ecosystem match (e.g. Ubuntu:22.04:LTS) over other releases
            if ($pkgEcosystem !== '' && strcasecmp($pkgEcosystem, $ecosystem) !== 0 && str_contains($ecosystem, ':')) {
                continue;
            }

            foreach ($affected['ranges'] ?? [] as $range) {
                foreach ($range['events'] ?? [] as $event) {
                    if (! empty($event['fixed'])) {
                        return (string) $event['fixed'];
                    }
                }
            }

            foreach ($affected['ecosystem_specific']['binaries'] ?? [] as $bin) {
                if (strcasecmp((string) ($bin['binary_name'] ?? ''), $packageName) === 0 && ! empty($bin['binary_version'])) {
                    return (string) $bin['binary_version'];
                }
            }
        }

        return null;
    }

    /**
     * Extract highest-priority CVSS score/vector/severity from NVD API 2.0 metrics block.
     *
     * @param  array<string, mixed>  $metrics
     * @return array{score: ?float, vector: ?string, version: ?string, severity: ?string}
     */
    protected function extractNvdCvssMetrics(array $metrics): array
    {
        $candidates = [
            ['key' => 'cvssMetricV40', 'version' => '4.0'],
            ['key' => 'cvssMetricV31', 'version' => '3.1'],
            ['key' => 'cvssMetricV30', 'version' => '3.0'],
            ['key' => 'cvssMetricV2', 'version' => '2.0'],
        ];

        foreach ($candidates as $candidate) {
            $entry = $metrics[$candidate['key']][0] ?? null;
            if (! is_array($entry)) {
                continue;
            }

            $cvssData = $entry['cvssData'] ?? [];
            $score = isset($cvssData['baseScore']) ? (float) $cvssData['baseScore'] : null;
            $severity = strtoupper((string) ($cvssData['baseSeverity'] ?? $entry['baseSeverity'] ?? ''));

            return [
                'score' => $score,
                'vector' => $cvssData['vectorString'] ?? null,
                'version' => $cvssData['version'] ?? $candidate['version'],
                'severity' => $severity !== '' ? $severity : Cve::severityFromCvss($score),
            ];
        }

        return [
            'score' => null,
            'vector' => null,
            'version' => null,
            'severity' => null,
        ];
    }

    /**
     * Upsert a server vulnerability while preserving existing triage status, notes,
     * and original detected_at timestamp across re-scans. Automatically reopens
     * expired risk-acceptance snoozes or previously fixed findings that reappeared.
     *
     * @param  array<string, mixed>  $rawOsvMatch
     * @return array{0: ServerVulnerability, 1: bool} Tuple of [vulnerability, isNewlyDetectedOrReopened]
     */
    protected function upsertServerVulnerability(
        Server $server,
        Cve $cve,
        Package $package,
        ?string $fixedVersion,
        array $rawOsvMatch
    ): array {
        $existing = ServerVulnerability::where('server_id', $server->id)
            ->where('cve_id', $cve->id)
            ->where('package_name', $package->name)
            ->where('installed_version', $package->version)
            ->first();

        if (! $existing) {
            $created = ServerVulnerability::create([
                'server_id' => $server->id,
                'package_id' => $package->id,
                'cve_id' => $cve->id,
                'package_name' => $package->name,
                'installed_version' => $package->version,
                'fixed_version' => $fixedVersion,
                'status' => ServerVulnerability::STATUS_OPEN,
                'is_kev' => $cve->is_kev,
                'detected_at' => now(),
                'resolved_at' => null,
                'raw_osv_match' => $rawOsvMatch,
            ]);

            return [$created, true];
        }

        $updates = [
            'package_id' => $package->id,
            'fixed_version' => $fixedVersion,
            'is_kev' => $cve->is_kev,
            'raw_osv_match' => $rawOsvMatch,
        ];

        $isNew = false;

        if ($existing->status === ServerVulnerability::STATUS_FIXED) {
            $updates['status'] = ServerVulnerability::STATUS_OPEN;
            $updates['detected_at'] = now();
            $updates['resolved_at'] = null;
            $updates['alerted_at'] = null;
            $isNew = true;
        } elseif ($existing->isSnoozeExpired()) {
            $updates['status'] = ServerVulnerability::STATUS_OPEN;
            $updates['triage_expires_at'] = null;
            $updates['resolved_at'] = null;
            $updates['alerted_at'] = null;
        }

        $existing->update($updates);

        return [$existing, $isNew];
    }

    /**
     * Mark non-fixed vulnerabilities no longer matched by the latest package snapshot as fixed.
     *
     * @param  array<int, int>  $activeVulnIds
     */
    protected function resolveRemovedVulnerabilities(Server $server, array $activeVulnIds): int
    {
        $query = ServerVulnerability::where('server_id', $server->id)
            ->where('status', '!=', ServerVulnerability::STATUS_FIXED);

        if (! empty($activeVulnIds)) {
            $query->whereNotIn('id', $activeVulnIds);
        }

        return (int) $query->update([
            'status' => ServerVulnerability::STATUS_FIXED,
            'resolved_at' => now(),
        ]);
    }
}
