<?php

namespace App\Http\Controllers;

use App\Models\CisaKev;
use App\Models\Cve;
use App\Models\OsvMirrorSync;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Inertia\Inertia;
use Inertia\Response;

class DeployGuideController extends Controller
{
    public function __invoke(Request $request): Response
    {
        $baseUrl = rtrim($request->getSchemeAndHttpHost(), '/');
        $enrollmentEnabled = ! empty(config('vpspatrol.enrollment_key'));

        $rawFiles = Cache::remember('vpspatrol:deploy:ansible_files:v1', now()->addMinutes(5), function (): array {
            $readFile = static function (string $relativePath, string $fallback = ''): string {
                $fullPath = base_path($relativePath);

                return is_readable($fullPath) ? (string) file_get_contents($fullPath) : $fallback;
            };

            return [
                'deployPlaybook' => $readFile('ansible/deploy-agent.yml'),
                'agentlessPlaybook' => $readFile('ansible/agentless-scan.yml'),
                'inventory' => $readFile('ansible/inventory.example.ini'),
                'agentScript' => $readFile('ansible/files/vpspatrol-agent.sh'),
            ];
        });

        $deployPlaybook = str_replace('http://localhost:8000', $baseUrl, $rawFiles['deployPlaybook']);
        $agentlessPlaybook = str_replace('http://localhost:8000', $baseUrl, $rawFiles['agentlessPlaybook']);
        $inventory = str_replace('https://vpspatrol.example.com', $baseUrl, $rawFiles['inventory']);
        $agentScript = $rawFiles['agentScript'];

        $mirrors = OsvMirrorSync::orderBy('ecosystem')->get()->map(fn (OsvMirrorSync $m): array => [
            'id' => $m->id,
            'ecosystem' => $m->ecosystem,
            'status' => $m->status,
            'advisories_count' => $m->advisories_count,
            'affected_rows_count' => $m->affected_rows_count,
            'last_error' => $m->last_error,
            'synced_at' => $m->synced_at?->toIso8601String(),
        ]);

        $feedStats = Cache::remember('vpspatrol:deploy:feed_stats:v1', now()->addSeconds(30), fn (): array => [
            'kev' => [
                'count' => CisaKev::count(),
                'last_synced_at' => CisaKev::max('updated_at'),
            ],
            'epss' => [
                'scored_count' => Cve::whereNotNull('epss_score')->count(),
                'total_cves' => Cve::where('cve_id', 'like', 'CVE-%')->count(),
                'last_synced_at' => Cve::max('epss_scored_at'),
            ],
        ]);

        $kevStats = $feedStats['kev'];
        $epssStats = $feedStats['epss'];

        return Inertia::render('Deploy/Index', [
            'baseUrl' => $baseUrl,
            'enrollmentEnabled' => $enrollmentEnabled,
            'matchMode' => (string) config('vpspatrol.osv.match_mode', 'local_first'),
            'kevStats' => $kevStats,
            'epssStats' => $epssStats,
            'mirrors' => $mirrors,
            'availableEcosystems' => SyncManagerController::SUPPORTED_ECOSYSTEMS,
            'files' => [
                'deployPlaybook' => $deployPlaybook,
                'agentlessPlaybook' => $agentlessPlaybook,
                'inventory' => $inventory,
                'agentScript' => $agentScript,
            ],
        ]);
    }
}
