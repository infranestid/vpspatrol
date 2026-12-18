<?php

namespace App\Http\Controllers;

use App\Jobs\MatchServerCvesJob;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Services\AgentScriptGenerator;
use App\Services\RemediationCommandGenerator;
use App\Services\SbomExportService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

class ServerController extends Controller
{
    public function index(Request $request): Response
    {
        $search = trim($request->string('search', '')->toString());
        $environment = strtolower(trim($request->string('environment', 'all')->toString()));
        $tag = strtolower(trim($request->string('tag', '')->toString()));

        $servers = Server::query()
            ->when(in_array($environment, Server::ENVIRONMENTS, true), fn ($q) => $q->environment($environment))
            ->when($search !== '', function ($q) use ($search): void {
                $needle = '%'.strtolower($search).'%';
                $q->where(function ($sub) use ($needle): void {
                    $sub->whereRaw('LOWER(name) LIKE ?', [$needle])
                        ->orWhereRaw('LOWER(COALESCE(hostname, \'\')) LIKE ?', [$needle])
                        ->orWhereRaw('LOWER(COALESCE(ip_address, \'\')) LIKE ?', [$needle]);
                });
            })
            ->withCount('tokens')
            ->latest()
            ->get()
            ->when($tag !== '', fn ($col) => $col->filter(fn (Server $s) => $s->hasTag($tag))->values())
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
                'status' => $server->status,
                'is_online' => $server->isOnline(),
                'is_vulnerable' => $server->isVulnerable(),
                'scan_status' => $server->scan_status,
                'last_seen_at' => $server->last_seen_at?->toIso8601String(),
                'packages_count' => $server->packages_count,
                'critical_count' => $server->critical_count,
                'high_count' => $server->high_count,
                'medium_count' => $server->medium_count,
                'low_count' => $server->low_count,
                'kev_count' => $server->kev_count,
                'tokens_count' => $server->tokens_count,
            ]);

        $availableTags = Server::whereNotNull('tags')
            ->pluck('tags')
            ->flatten()
            ->filter(fn ($t) => is_string($t) && $t !== '')
            ->unique()
            ->sort()
            ->values()
            ->all();

        return Inertia::render('Servers/Index', [
            'servers' => $servers,
            'availableTags' => $availableTags,
            'filters' => [
                'search' => $search,
                'environment' => in_array($environment, Server::ENVIRONMENTS, true) ? $environment : 'all',
                'tag' => $tag,
            ],
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'environment' => ['nullable', 'in:production,staging,development,testing'],
            'tags' => ['nullable'],
            'hostname' => ['nullable', 'string', 'max:255'],
            'ip_address' => ['nullable', 'ip'],
        ]);

        $server = Server::create([
            'user_id' => $request->user()?->id,
            'name' => $validated['name'],
            'environment' => $validated['environment'] ?? 'production',
            'tags' => Server::normalizeTags($validated['tags'] ?? null),
            'hostname' => $validated['hostname'] ?? null,
            'ip_address' => $validated['ip_address'] ?? null,
            'status' => 'pending',
            'scan_status' => 'idle',
        ]);

        $token = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;
        AuditLog::record('server.created', 'server', $server->name, [
            'environment' => $server->environment,
            'tags' => $server->tags,
        ]);

        return redirect()
            ->route('servers.show', $server)
            ->with('success', "Server '{$server->name}' created and API token generated.")
            ->with('generatedToken', $token)
            ->with('generatedServerId', $server->id);
    }

    public function show(
        Request $request,
        Server $server,
        AgentScriptGenerator $scriptGenerator,
        RemediationCommandGenerator $remediationGenerator
    ): Response {
        $severity = strtoupper($request->string('severity', 'ALL')->toString());
        $status = strtolower($request->string('status', 'all')->toString());
        $kevOnly = $request->boolean('kev_only', false);

        if (! in_array($status, ['all', 'active', 'open', 'in_progress', 'accepted_risk', 'false_positive'], true)) {
            $status = 'all';
        }

        $allOpenVulns = $server->openVulnerabilities()->with('cve')->get();
        $remediation = $remediationGenerator->generate($server, $allOpenVulns);

        $vulnerabilities = $server->vulnerabilities()
            ->notFixed()
            ->with(['cve', 'triagedBy:id,name'])
            ->when($status === 'active', fn ($q) => $q->activeRisk())
            ->when(
                $status === 'accepted_risk',
                fn ($q) => $q->whereIn('status', [ServerVulnerability::STATUS_ACCEPTED_RISK, ServerVulnerability::STATUS_IGNORED])
            )
            ->when(
                in_array($status, ['open', 'in_progress', 'false_positive'], true),
                fn ($q) => $q->where('status', $status)
            )
            ->when($kevOnly, fn ($q) => $q->where('is_kev', true))
            ->when(
                in_array($severity, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], true),
                fn ($q) => $q->whereHas('cve', fn ($c) => $c->where('severity', $severity))
            )
            ->get()
            ->sortByDesc(fn (ServerVulnerability $v) => [
                $v->isSuppressed() ? 0 : 1,
                $v->is_kev ? 1 : 0,
                $v->cve?->cvss_score ?? -1,
            ])
            ->values()
            ->map(fn (ServerVulnerability $v): array => [
                'id' => $v->id,
                'cve_id' => $v->cve?->cve_id ?? 'UNKNOWN',
                'osv_id' => $v->cve?->osv_id,
                'summary' => $v->cve?->summary,
                'description' => $v->cve?->description,
                'severity' => $v->cve?->severity ?? 'UNKNOWN',
                'cvss_score' => $v->cve?->cvss_score,
                'cvss_vector' => $v->cve?->cvss_vector,
                'epss_score' => $v->cve?->epss_score,
                'epss_percentile' => $v->cve?->epss_percentile,
                'is_kev' => $v->is_kev,
                'kev_due_date' => $v->cve?->kev_due_date?->toDateString(),
                'kev_ransomware_use' => $v->cve?->kev_ransomware_use,
                'package_name' => $v->package_name,
                'installed_version' => $v->installed_version,
                'fixed_version' => $v->fixed_version,
                'status' => $v->status,
                'triage_note' => $v->triage_note,
                'triage_expires_at' => $v->triage_expires_at?->toIso8601String(),
                'triaged_by_name' => $v->triagedBy?->name,
                'triaged_at' => $v->triaged_at?->toIso8601String(),
                'is_snooze_expired' => $v->isSnoozeExpired(),
                'is_suppressed' => $v->isSuppressed(),
                'detected_at' => $v->detected_at?->toIso8601String(),
                'references' => array_slice($v->cve?->references ?? [], 0, 3),
            ]);

        $packages = $server->packages()
            ->orderBy('name')
            ->limit(250)
            ->get(['id', 'name', 'version', 'architecture', 'ecosystem', 'source_package']);

        $scans = $server->scans()
            ->latest()
            ->limit(30)
            ->get()
            ->map(fn ($scan): array => [
                'id' => $scan->id,
                'status' => $scan->status,
                'match_mode' => $scan->match_mode,
                'packages_count' => $scan->packages_count,
                'total_active_vulns' => $scan->total_active_vulns,
                'new_cves_count' => $scan->new_cves_count,
                'resolved_cves_count' => $scan->resolved_cves_count,
                'kev_count' => $scan->kev_count,
                'critical_count' => $scan->critical_count,
                'high_count' => $scan->high_count,
                'medium_count' => $scan->medium_count,
                'low_count' => $scan->low_count,
                'duration_ms' => $scan->duration_ms,
                'error_message' => $scan->error_message,
                'completed_at' => ($scan->completed_at ?? $scan->created_at)?->toIso8601String(),
            ]);

        $generatedToken = $request->session()->get('generatedServerId') === $server->id
            ? $request->session()->get('generatedToken')
            : null;

        $agentScript = $scriptGenerator->generate(
            $generatedToken ?: '<YOUR_SERVER_API_TOKEN>',
            $request->getSchemeAndHttpHost()
        );

        return Inertia::render('Servers/Show', [
            'server' => [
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
                'architecture' => $server->architecture,
                'package_manager' => $server->package_manager,
                'ecosystem' => $server->resolveOsvEcosystem(),
                'status' => $server->status,
                'is_online' => $server->isOnline(),
                'is_vulnerable' => $server->isVulnerable(),
                'scan_status' => $server->scan_status,
                'last_scan_error' => $server->last_scan_error,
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
                'security_hygiene' => $server->security_hygiene,
                'has_active_token' => $server->tokens()->exists(),
            ],
            'vulnerabilities' => $vulnerabilities,
            'packages' => $packages,
            'scans' => $scans,
            'remediation' => $remediation,
            'agentScript' => $agentScript,
            'generatedToken' => $generatedToken,
            'filters' => [
                'severity' => $severity,
                'status' => $status,
                'kev_only' => $kevOnly,
            ],
        ]);
    }

    public function update(Request $request, Server $server): RedirectResponse
    {
        $validated = $request->validate([
            'name' => ['sometimes', 'required', 'string', 'max:120'],
            'environment' => ['sometimes', 'required', 'in:production,staging,development,testing'],
            'tags' => ['nullable'],
            'hostname' => ['nullable', 'string', 'max:255'],
            'ip_address' => ['nullable', 'ip'],
        ]);

        $payload = [];
        if (array_key_exists('name', $validated)) {
            $payload['name'] = $validated['name'];
        }
        if (array_key_exists('environment', $validated)) {
            $payload['environment'] = $validated['environment'];
        }
        if ($request->has('tags')) {
            $payload['tags'] = Server::normalizeTags($validated['tags'] ?? null);
        }
        if (array_key_exists('hostname', $validated)) {
            $payload['hostname'] = $validated['hostname'];
        }
        if (array_key_exists('ip_address', $validated)) {
            $payload['ip_address'] = $validated['ip_address'];
        }

        $server->update($payload);
        AuditLog::record('server.updated', 'server', $server->name, $payload);

        return back()->with('success', "Server '{$server->name}' updated.");
    }

    public function destroy(Server $server): RedirectResponse
    {
        $name = $server->name;
        $server->tokens()->delete();
        $server->delete();
        AuditLog::record('server.deleted', 'server', $name);

        return redirect()
            ->route('servers.index')
            ->with('success', "Server '{$name}' deleted.");
    }

    public function regenerateToken(Server $server): RedirectResponse
    {
        $server->tokens()->delete();
        $token = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;
        AuditLog::record('server.token_rotated', 'server', $server->name);

        return redirect()
            ->route('servers.show', $server)
            ->with('success', 'New Sanctum API token generated. Previous token has been revoked.')
            ->with('generatedToken', $token)
            ->with('generatedServerId', $server->id);
    }

    public function triggerScan(Server $server): RedirectResponse
    {
        if ($server->packages_count === 0) {
            return back()->with('error', 'No packages ingested yet. Run the agent script on this server first.');
        }

        $server->update(['scan_status' => 'queued', 'last_scan_error' => null]);
        MatchServerCvesJob::dispatch($server->id);

        return back()->with('success', "CVE re-scan queued for '{$server->name}'.");
    }

    public function updateVulnerabilityStatus(
        Request $request,
        Server $server,
        ServerVulnerability $vulnerability
    ): RedirectResponse {
        abort_unless($vulnerability->server_id === $server->id, 404);

        $validated = $request->validate([
            'status' => ['required', 'in:open,in_progress,accepted_risk,false_positive,ignored'],
            'triage_note' => ['nullable', 'string', 'max:1000'],
            'snooze_days' => ['nullable', 'integer', 'in:7,14,30,60,90'],
        ]);

        $status = $validated['status'];
        $expiresAt = (in_array($status, [ServerVulnerability::STATUS_ACCEPTED_RISK, ServerVulnerability::STATUS_IGNORED], true) && ! empty($validated['snooze_days']))
            ? now()->addDays((int) $validated['snooze_days'])
            : null;

        $isSuppressed = in_array($status, ServerVulnerability::SUPPRESSED_STATUSES, true);

        $vulnerability->update([
            'status' => $status,
            'triage_note' => isset($validated['triage_note']) && trim((string) $validated['triage_note']) !== ''
                ? trim((string) $validated['triage_note'])
                : null,
            'triage_expires_at' => $expiresAt,
            'triaged_by' => $request->user()?->id,
            'triaged_at' => now(),
            'resolved_at' => $isSuppressed ? now() : null,
        ]);

        $server->recalculateVulnerabilityCounters();
        AuditLog::record('vuln.triaged', 'vulnerability', ($vulnerability->cve?->cve_id ?? 'CVE').' @ '.$server->name, [
            'status' => $status,
            'package' => $vulnerability->package_name,
            'note' => $vulnerability->triage_note,
        ]);

        return back()->with('success', "Vulnerability triage updated to '{$status}'.");
    }

    public function exportSbom(Server $server, SbomExportService $sbomService): StreamedResponse
    {
        $bom = $sbomService->generateCycloneDx($server);
        $slug = preg_replace('/[^a-zA-Z0-9_-]/', '-', $server->name) ?: 'server';
        $filename = "sbom-{$slug}-cyclonedx-".now()->format('Y-m-d').'.json';

        return response()->streamDownload(function () use ($bom): void {
            echo json_encode($bom, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        }, $filename, [
            'Content-Type' => 'application/vnd.cyclonedx+json; charset=UTF-8',
        ]);
    }
}
