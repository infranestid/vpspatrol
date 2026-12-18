<?php

namespace Tests\Feature;

use App\Jobs\MatchServerCvesJob;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\User;
use App\Services\CyberRiskIndexService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class HygieneAndAuditLogTest extends TestCase
{
    use RefreshDatabase;

    public function test_ingest_stores_security_hygiene_and_affects_risk_index(): void
    {
        Queue::fake();

        $server = Server::create([
            'name' => 'hygiene-test-01',
            'status' => 'pending',
        ]);
        $token = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;

        $this->withToken($token)
            ->postJson('/api/v1/ingest', [
                'hostname' => 'hygiene-test-01',
                'os_distro' => 'ubuntu',
                'os_version' => '22.04',
                'kernel_version' => '5.15.0-91-generic',
                'package_manager' => 'dpkg',
                'hygiene' => [
                    'reboot_required' => true,
                    'firewall_active' => false,
                    'firewall_tool' => 'ufw',
                    'ssh_root_login' => 'yes',
                ],
                'packages' => [
                    ['name' => 'openssl', 'version' => '3.0.2-0ubuntu1.10'],
                ],
            ])
            ->assertStatus(202);

        Queue::assertPushed(MatchServerCvesJob::class);

        $server->refresh();
        $this->assertTrue($server->reboot_required);
        $this->assertFalse($server->firewall_active);
        $this->assertSame('yes', $server->ssh_root_login);
        $this->assertSame('ufw', $server->security_hygiene['firewall_tool'] ?? null);

        $risk = app(CyberRiskIndexService::class)->calculateCurrent();
        $this->assertGreaterThanOrEqual(40.0, $risk['subindexes']['hygiene']['score']);
    }

    public function test_audit_log_records_server_lifecycle_and_renders_page(): void
    {
        $admin = User::create([
            'name' => 'SecOps Admin',
            'email' => 'secops@example.com',
            'role' => User::ROLE_ADMIN,
            'password' => bcrypt('password123'),
        ]);

        $this->actingAs($admin)
            ->post('/servers', [
                'name' => 'audit-target-01',
                'environment' => 'production',
                'tags' => 'web,dmz',
            ])
            ->assertRedirect();

        $this->assertDatabaseHas('audit_logs', [
            'actor_email' => 'secops@example.com',
            'action' => 'server.created',
            'target_label' => 'audit-target-01',
        ]);

        $this->actingAs($admin)
            ->get('/audit-log?category=server')
            ->assertOk();

        $this->assertGreaterThanOrEqual(1, AuditLog::count());
    }
}
