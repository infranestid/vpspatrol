<?php

namespace Tests\Feature;

use App\Models\AuditLog;
use App\Models\Cve;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class IntegrationApiAndHealthTest extends TestCase
{
    use RefreshDatabase;

    public function test_public_health_endpoint_returns_ok(): void
    {
        $this->getJson('/api/v1/health')
            ->assertOk()
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('checks.database.ok', true)
            ->assertJsonPath('checks.cache.ok', true);
    }

    public function test_personal_read_api_token_accesses_summary_servers_and_vulnerabilities(): void
    {
        $user = User::create([
            'name' => 'API Consumer',
            'email' => 'api@example.com',
            'role' => User::ROLE_ADMIN,
            'password' => bcrypt('password123'),
        ]);

        $server = Server::create([
            'name' => 'prod-edge-01',
            'environment' => 'production',
            'tags' => ['edge'],
            'status' => 'online',
            'last_seen_at' => now(),
        ]);

        $cve = Cve::create([
            'cve_id' => 'CVE-2025-99999',
            'severity' => 'CRITICAL',
            'cvss_score' => 9.8,
            'epss_score' => 0.91234,
            'is_kev' => true,
        ]);

        ServerVulnerability::create([
            'server_id' => $server->id,
            'cve_id' => $cve->id,
            'package_name' => 'openssl',
            'installed_version' => '3.0.2-1',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => true,
            'detected_at' => now(),
        ]);
        $server->recalculateVulnerabilityCounters();

        // Unauthenticated requests are rejected
        $this->getJson('/api/v1/summary')->assertUnauthorized();

        // Server ingest token cannot access read-only user endpoints
        $serverToken = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;
        $this->withToken($serverToken)->getJson('/api/v1/summary')->assertForbidden();

        // Reset in-memory Sanctum guard user between distinct tokens in one test method
        auth()->forgetGuards();

        // User read token succeeds across all 3 read-only endpoints
        $readToken = $user->createToken('Grafana', ['read'])->plainTextToken;

        $this->withToken($readToken)
            ->getJson('/api/v1/summary')
            ->assertOk()
            ->assertJsonPath('kpis.total_servers', 1)
            ->assertJsonPath('kpis.kev_findings', 1);

        $this->withToken($readToken)
            ->getJson('/api/v1/servers?environment=production&tag=edge')
            ->assertOk()
            ->assertJsonPath('count', 1)
            ->assertJsonPath('data.0.name', 'prod-edge-01');

        $this->withToken($readToken)
            ->getJson('/api/v1/vulnerabilities?kev_only=1')
            ->assertOk()
            ->assertJsonPath('count', 1)
            ->assertJsonPath('data.0.cve_id', 'CVE-2025-99999');
    }

    public function test_audit_log_csv_export_streams_valid_csv(): void
    {
        $user = User::create([
            'name' => 'Auditor',
            'email' => 'auditor@example.com',
            'role' => User::ROLE_VIEWER,
            'password' => bcrypt('password123'),
        ]);

        AuditLog::record('server.created', 'server', 'prod-01', ['env' => 'production'], $user);

        $this->actingAs($user)
            ->get('/audit-log/export.csv')
            ->assertOk()
            ->assertHeader('content-type', 'text/csv; charset=UTF-8');
    }
}
