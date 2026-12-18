<?php

namespace Tests\Feature;

use App\Models\AlertChannel;
use App\Models\Cve;
use App\Models\Server;
use App\Services\EpssEnrichmentService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class EpssAndServerTagsTest extends TestCase
{
    use RefreshDatabase;

    public function test_epss_service_enriches_local_cves_from_first_org_api(): void
    {
        $cve = Cve::create([
            'cve_id' => 'CVE-2024-6387',
            'severity' => 'HIGH',
            'cvss_score' => 8.1,
            'is_kev' => false,
        ]);

        Http::fake([
            'https://api.first.org/data/v1/epss*' => Http::response([
                'status' => 'OK',
                'data' => [
                    [
                        'cve' => 'CVE-2024-6387',
                        'epss' => '0.87452',
                        'percentile' => '0.99410',
                        'date' => '2026-12-14',
                    ],
                ],
            ], 200),
        ]);

        $service = app(EpssEnrichmentService::class);
        $result = $service->enrichCveIds(['CVE-2024-6387', 'INVALID-ID']);

        $this->assertSame(1, $result['requested']);
        $this->assertSame(1, $result['updated']);
        $this->assertSame(0, $result['failed_batches']);

        $cve->refresh();
        $this->assertEqualsWithDelta(0.87452, $cve->epss_score, 0.00001);
        $this->assertEqualsWithDelta(0.99410, $cve->epss_percentile, 0.00001);
        $this->assertNotNull($cve->epss_scored_at);
    }

    public function test_server_tags_normalization_and_alert_channel_scope_matching(): void
    {
        $tags = Server::normalizeTags(' Web, DB-Primary ,  web , DMZ!@# , ');
        $this->assertSame(['web', 'db-primary', 'dmz'], $tags);

        $prodDb = Server::create([
            'name' => 'prod-db-01',
            'environment' => 'production',
            'tags' => ['db', 'postgres'],
            'status' => 'online',
        ]);

        $stagingWeb = Server::create([
            'name' => 'stg-web-01',
            'environment' => 'staging',
            'tags' => ['web'],
            'status' => 'online',
        ]);

        $prodDbChannel = AlertChannel::create([
            'name' => 'Prod DB Alerts',
            'type' => AlertChannel::TYPE_WEBHOOK,
            'config' => ['webhook_url' => 'https://example.com/hook'],
            'min_severity' => AlertChannel::SEVERITY_CRITICAL,
            'notify_on_kev' => true,
            'environment_filter' => 'production',
            'tag_filter' => 'db',
            'is_active' => true,
        ]);

        $this->assertTrue($prodDbChannel->matchesServerScope($prodDb));
        $this->assertFalse($prodDbChannel->matchesServerScope($stagingWeb));
    }
}
