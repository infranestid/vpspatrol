<?php

namespace Tests\Feature;

use App\Jobs\MatchServerCvesJob;
use App\Models\Server;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class ApiEnrollAndIngestTest extends TestCase
{
    use RefreshDatabase;

    public function test_enroll_rejects_invalid_key_and_issues_token_idempotently(): void
    {
        config(['vpspatrol.enrollment_key' => 'test-secret-enroll-key']);

        $this->postJson('/api/v1/enroll', [
            'hostname' => 'node-01.internal',
        ], ['X-Enrollment-Key' => 'wrong-key'])
            ->assertUnauthorized();

        $first = $this->postJson('/api/v1/enroll', [
            'hostname' => 'node-01.internal',
            'os_distro' => 'ubuntu',
            'os_version' => '22.04',
        ], ['X-Enrollment-Key' => 'test-secret-enroll-key'])
            ->assertCreated()
            ->assertJsonPath('status', 'enrolled')
            ->assertJsonStructure(['server' => ['id', 'uuid', 'hostname'], 'token', 'ingest_url']);

        $this->assertNotEmpty($first->json('token'));

        // Calling enroll again for same hostname is idempotent and does not revoke existing token
        $this->postJson('/api/v1/enroll', [
            'hostname' => 'node-01.internal',
        ], ['X-Enrollment-Key' => 'test-secret-enroll-key'])
            ->assertOk()
            ->assertJsonPath('status', 'already_enrolled')
            ->assertJsonPath('token', null);

        $this->assertDatabaseCount('servers', 1);
    }

    public function test_ingest_dispatches_job_and_skips_unchanged_hash(): void
    {
        Queue::fake();

        $server = Server::create([
            'name' => 'ci-ubuntu-01',
            'status' => 'pending',
            'scan_status' => 'idle',
        ]);
        $token = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;

        $payload = [
            'hostname' => 'ci-ubuntu-01',
            'os_distro' => 'ubuntu',
            'os_version' => '22.04',
            'kernel_version' => '5.15.0-91-generic',
            'package_manager' => 'dpkg',
            'packages' => [
                ['name' => 'openssl', 'version' => '3.0.2-0ubuntu1.10', 'architecture' => 'amd64'],
                ['name' => 'curl', 'version' => '7.81.0-1ubuntu1.13', 'architecture' => 'amd64'],
            ],
        ];

        // Rejects unauthenticated requests
        $this->postJson('/api/v1/ingest', $payload)->assertUnauthorized();

        // First ingest queues CVE matching job
        $this->postJson('/api/v1/ingest', $payload, [
            'Authorization' => "Bearer {$token}",
        ])
            ->assertAccepted()
            ->assertJsonPath('status', 'accepted')
            ->assertJsonPath('packages_ingested', 2)
            ->assertJsonPath('scan_status', 'queued');

        Queue::assertPushed(MatchServerCvesJob::class, 1);

        // Simulate completed scan
        $server->refresh();
        $server->update([
            'scan_status' => 'completed',
            'last_scanned_at' => now(),
        ]);

        // Second identical ingest within TTL must skip re-scan via packages_hash diffing
        $this->postJson('/api/v1/ingest', $payload, [
            'Authorization' => "Bearer {$token}",
        ])
            ->assertOk()
            ->assertJsonPath('status', 'unchanged')
            ->assertJsonPath('scan_status', 'skipped_unchanged');

        Queue::assertPushed(MatchServerCvesJob::class, 1);
    }
}
