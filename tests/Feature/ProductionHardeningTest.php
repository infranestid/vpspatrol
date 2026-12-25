<?php

namespace Tests\Feature;

use App\Models\Server;
use App\Services\AgentScriptGenerator;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ProductionHardeningTest extends TestCase
{
    use RefreshDatabase;

    public function test_security_headers_are_attached_to_responses(): void
    {
        $this->getJson('/api/v1/health')
            ->assertOk()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('X-Frame-Options', 'SAMEORIGIN')
            ->assertHeader('X-Permitted-Cross-Domain-Policies', 'none');
    }

    public function test_server_online_threshold_defaults_to_420_minutes_and_supports_new_distros(): void
    {
        $onlineServer = Server::create([
            'name' => 'ubuntu-26-node',
            'os_distro' => 'ubuntu',
            'os_version' => '26.04',
            'status' => 'online',
            'last_seen_at' => now()->subMinutes(390), // 6.5 hours ago -> still online within 420m
        ]);

        $offlineServer = Server::create([
            'name' => 'debian-13-node',
            'os_distro' => 'debian',
            'os_version' => '13',
            'status' => 'online',
            'last_seen_at' => now()->subMinutes(430), // > 7 hours ago -> offline
        ]);

        $this->assertTrue($onlineServer->isOnline());
        $this->assertFalse($offlineServer->isOnline());
        $this->assertSame('Ubuntu:26.04:LTS', $onlineServer->resolveOsvEcosystem());
        $this->assertSame('Debian:13', $offlineServer->resolveOsvEcosystem());
    }

    public function test_agent_script_uses_temp_file_single_quoted_token_reboot_cron_and_multi_firewall(): void
    {
        $payload = app(AgentScriptGenerator::class)->generate('12|abcDEFtoken', 'https://vpspatrol.example.com');

        $this->assertStringContainsString('--data-binary "@${PAYLOAD_FILE}"', $payload['script']);
        $this->assertStringContainsString("trap 'rm -f \"\${PAYLOAD_FILE:-}\"' EXIT", $payload['script']);
        $this->assertStringContainsString('crowdsec-firewall-bouncer', $payload['script']);
        $this->assertStringContainsString('/etc/csf/csf.disable', $payload['script']);
        $this->assertStringContainsString("VPSPATROL_TOKEN='12|abcDEFtoken'", $payload['installCommand']);
        $this->assertStringContainsString('@reboot root sleep 30', $payload['cron']);
    }
}
