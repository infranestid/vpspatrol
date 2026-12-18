<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Requests\Api\IngestRequest;
use App\Jobs\MatchServerCvesJob;
use App\Models\Package;
use App\Models\Server;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\DB;

class IngestController extends Controller
{
    /**
     * Ingest package snapshot from a lightweight VPS agent.
     * Protected by auth:sanctum (using Server personal access tokens).
     */
    public function __invoke(IngestRequest $request): JsonResponse
    {
        $server = $request->user();

        if (! $server instanceof Server) {
            return response()->json([
                'message' => 'This endpoint requires a valid Server API token.',
            ], 403);
        }

        if (! $server->tokenCan('ingest') && ! $server->tokenCan('*')) {
            return response()->json([
                'message' => 'Token does not have the required ingest ability.',
            ], 403);
        }

        // Ensure fresh state from DB (important for Octane & multi-request tests)
        $server->refresh();

        $validated = $request->validated();
        $now = now();

        $hygiene = is_array($validated['hygiene'] ?? null) ? $validated['hygiene'] : null;

        $hygieneFields = [];
        if ($hygiene !== null) {
            if (array_key_exists('reboot_required', $hygiene) && $hygiene['reboot_required'] !== null) {
                $hygieneFields['reboot_required'] = (bool) $hygiene['reboot_required'];
            }
            if (array_key_exists('firewall_active', $hygiene)) {
                $hygieneFields['firewall_active'] = $hygiene['firewall_active'] === null
                    ? null
                    : (bool) $hygiene['firewall_active'];
            }
            if (array_key_exists('ssh_root_login', $hygiene) && $hygiene['ssh_root_login'] !== null) {
                $hygieneFields['ssh_root_login'] = strtolower(trim((string) $hygiene['ssh_root_login']));
            }
            $hygieneFields['security_hygiene'] = [
                'firewall_tool' => isset($hygiene['firewall_tool']) ? strtolower(trim((string) $hygiene['firewall_tool'])) : null,
                'ssh_password_auth' => isset($hygiene['ssh_password_auth']) ? strtolower(trim((string) $hygiene['ssh_password_auth'])) : null,
                'checked_at' => $now->toIso8601String(),
            ];
        }

        $server->fill(array_merge([
            'hostname' => $validated['hostname'],
            'os_distro' => strtolower(trim($validated['os_distro'])),
            'os_version' => trim($validated['os_version']),
            'kernel_version' => trim($validated['kernel_version']),
            'architecture' => $validated['architecture'] ?? $server->architecture,
            'package_manager' => $validated['package_manager'] ?? $server->package_manager,
            'ip_address' => $validated['ip_address'] ?? $request->ip(),
            'metadata' => array_merge($server->metadata ?? [], $validated['metadata'] ?? []),
            'status' => 'online',
            'last_seen_at' => $now,
        ], $hygieneFields));

        $ecosystem = $server->resolveOsvEcosystem();

        // Deduplicate incoming packages by (name, version, architecture)
        $uniquePackages = [];
        foreach ($validated['packages'] as $pkg) {
            $name = trim($pkg['name']);
            $version = trim($pkg['version']);
            $arch = isset($pkg['architecture']) ? trim($pkg['architecture']) : null;
            $source = isset($pkg['source_package']) ? trim($pkg['source_package']) : null;

            $dedupKey = "{$name}|{$version}|{$arch}";
            if (isset($uniquePackages[$dedupKey])) {
                continue;
            }

            $uniquePackages[$dedupKey] = [
                'server_id' => $server->id,
                'name' => $name,
                'version' => $version,
                'ecosystem' => $ecosystem,
                'architecture' => $arch,
                'source_package' => $source,
                'created_at' => $now,
                'updated_at' => $now,
            ];
        }

        // Compute deterministic SHA-256 hash of (ecosystem + sorted package list)
        ksort($uniquePackages);
        $hashInput = $ecosystem.'|'.implode(';', array_keys($uniquePackages));
        $packagesHash = hash('sha256', $hashInput);

        $packageRows = array_values($uniquePackages);
        $packagesCount = count($packageRows);

        $cacheTtlHours = max(1, (int) config('vpspatrol.osv.cache_ttl_hours', 6));
        $isRecentCompletedScan = $server->scan_status === 'completed'
            && $server->last_scanned_at !== null
            && $server->last_scanned_at->greaterThanOrEqualTo(now()->subHours($cacheTtlHours));

        // Hash diffing: skip DB rewrite & OSV re-scan if package inventory is unchanged within TTL
        if (! $request->boolean('force') && $server->packages_hash === $packagesHash && $isRecentCompletedScan) {
            $server->save();

            return response()->json([
                'status' => 'unchanged',
                'server' => [
                    'uuid' => $server->uuid,
                    'name' => $server->name,
                    'hostname' => $server->hostname,
                    'ecosystem' => $ecosystem,
                ],
                'packages_ingested' => $packagesCount,
                'packages_hash' => $packagesHash,
                'scan_status' => 'skipped_unchanged',
                'received_at' => $now->toIso8601String(),
            ], 200);
        }

        $server->scan_status = 'queued';
        $server->last_scan_error = null;
        $server->packages_hash = $packagesHash;

        DB::transaction(function () use ($server, $packageRows, $packagesCount): void {
            $server->packages_count = $packagesCount;
            $server->save();

            // Replace server package snapshot atomically
            Package::where('server_id', $server->id)->delete();

            foreach (array_chunk($packageRows, 500) as $chunk) {
                Package::insert($chunk);
            }
        });

        // Dispatch non-blocking CVE matching job after DB transaction commits
        MatchServerCvesJob::dispatch($server->id)->afterCommit();

        return response()->json([
            'status' => 'accepted',
            'server' => [
                'uuid' => $server->uuid,
                'name' => $server->name,
                'hostname' => $server->hostname,
                'ecosystem' => $ecosystem,
            ],
            'packages_ingested' => $packagesCount,
            'packages_hash' => $packagesHash,
            'scan_status' => 'queued',
            'received_at' => $now->toIso8601String(),
        ], 202);
    }
}
