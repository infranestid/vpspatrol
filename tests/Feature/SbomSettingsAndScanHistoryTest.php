<?php

namespace Tests\Feature;

use App\Models\Cve;
use App\Models\Package;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Models\User;
use App\Services\SbomExportService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class SbomSettingsAndScanHistoryTest extends TestCase
{
    use RefreshDatabase;

    public function test_cyclonedx_sbom_export_contains_purls_and_vulnerabilities(): void
    {
        $admin = User::create([
            'name' => 'Admin',
            'email' => 'admin@example.com',
            'role' => User::ROLE_ADMIN,
            'password' => bcrypt('password123'),
        ]);

        $server = Server::create([
            'name' => 'prod-api-01',
            'environment' => 'production',
            'tags' => ['api', 'dmz'],
            'hostname' => 'prod-api-01',
            'os_distro' => 'ubuntu',
            'os_version' => '22.04',
            'package_manager' => 'dpkg',
            'status' => 'online',
        ]);

        $pkg = Package::create([
            'server_id' => $server->id,
            'name' => 'openssl',
            'version' => '3.0.2-0ubuntu1.10',
            'architecture' => 'amd64',
            'ecosystem' => 'Ubuntu:22.04:LTS',
        ]);

        $cve = Cve::create([
            'cve_id' => 'CVE-2024-5535',
            'severity' => 'HIGH',
            'cvss_score' => 7.5,
            'epss_score' => 0.42100,
            'epss_percentile' => 0.96000,
            'is_kev' => false,
        ]);

        ServerVulnerability::create([
            'server_id' => $server->id,
            'package_id' => $pkg->id,
            'cve_id' => $cve->id,
            'package_name' => 'openssl',
            'installed_version' => '3.0.2-0ubuntu1.10',
            'fixed_version' => '3.0.2-0ubuntu1.18',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => false,
            'detected_at' => now(),
        ]);

        $bom = app(SbomExportService::class)->generateCycloneDx($server);

        $this->assertSame('CycloneDX', $bom['bomFormat']);
        $this->assertSame('1.5', $bom['specVersion']);
        $this->assertCount(1, $bom['components']);
        $this->assertSame('pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?arch=amd64', $bom['components'][0]['purl']);
        $this->assertCount(1, $bom['vulnerabilities']);
        $this->assertSame('CVE-2024-5535', $bom['vulnerabilities'][0]['id']);

        $this->actingAs($admin)
            ->get("/servers/{$server->id}/sbom.json")
            ->assertOk()
            ->assertHeader('content-type', 'application/vnd.cyclonedx+json; charset=UTF-8');
    }

    public function test_rbac_allows_admin_and_restricts_viewer_in_settings(): void
    {
        $admin = User::create([
            'name' => 'Root Admin',
            'email' => 'root@example.com',
            'role' => User::ROLE_ADMIN,
            'password' => bcrypt('password123'),
        ]);

        // Admin creates a Viewer user
        $this->actingAs($admin)
            ->post('/settings/users', [
                'name' => 'Auditor Viewer',
                'email' => 'viewer@example.com',
                'role' => 'viewer',
                'password' => 'secret1234',
                'password_confirmation' => 'secret1234',
            ])
            ->assertRedirect();

        $viewer = User::where('email', 'viewer@example.com')->firstOrFail();
        $this->assertTrue($viewer->isViewer());

        // Viewer cannot create another user (blocked by EnsureAdmin middleware)
        $this->actingAs($viewer)
            ->postJson('/settings/users', [
                'name' => 'Hacker',
                'email' => 'hacker@example.com',
                'role' => 'admin',
                'password' => 'secret1234',
                'password_confirmation' => 'secret1234',
            ])
            ->assertForbidden();

        // Admin cannot delete themselves
        $this->actingAs($admin)
            ->delete("/settings/users/{$admin->id}")
            ->assertRedirect();
        $this->assertDatabaseHas('users', ['id' => $admin->id]);

        // Admin can delete viewer
        $this->actingAs($admin)
            ->delete("/settings/users/{$viewer->id}")
            ->assertRedirect();
        $this->assertDatabaseMissing('users', ['id' => $viewer->id]);
    }
}
