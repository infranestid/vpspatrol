<?php

namespace Tests\Feature;

use App\Models\Cve;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Services\CyberRiskIndexService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class CyberRiskIndexTest extends TestCase
{
    use RefreshDatabase;

    public function test_returns_zero_risk_when_fleet_is_empty(): void
    {
        $service = app(CyberRiskIndexService::class);
        $calc = $service->calculateCurrent();

        $this->assertSame(0.0, $calc['overall_score']);
        $this->assertSame('Low', $calc['level']);
    }

    public function test_elevates_risk_score_when_critical_and_kev_findings_exist(): void
    {
        $server = Server::create([
            'name' => 'prod-critical-01',
            'status' => 'online',
            'last_seen_at' => now(),
            'critical_count' => 5,
            'high_count' => 10,
            'medium_count' => 4,
            'low_count' => 1,
            'kev_count' => 2,
        ]);

        $cve = Cve::create([
            'cve_id' => 'CVE-2023-4863',
            'severity' => 'CRITICAL',
            'cvss_score' => 9.8,
            'is_kev' => true,
            'kev_ransomware_use' => 'Known',
        ]);

        ServerVulnerability::create([
            'server_id' => $server->id,
            'cve_id' => $cve->id,
            'package_name' => 'libwebp7',
            'installed_version' => '1.2.2-2ubuntu0.22.04.1',
            'fixed_version' => '1.2.2-2ubuntu0.22.04.2',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => true,
            'detected_at' => now(),
        ]);

        $service = app(CyberRiskIndexService::class);
        $snapshot = $service->recordDailySnapshot();

        $this->assertNotNull($snapshot);
        $this->assertGreaterThan(50.0, $snapshot->overall_score);
        $this->assertGreaterThanOrEqual(70.0, $snapshot->exploitability_score);
        $this->assertDatabaseCount('risk_snapshots', 1);
    }
}
