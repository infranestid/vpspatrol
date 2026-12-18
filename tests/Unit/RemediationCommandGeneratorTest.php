<?php

namespace Tests\Unit;

use App\Models\Cve;
use App\Models\Server;
use App\Models\ServerVulnerability;
use App\Services\RemediationCommandGenerator;
use Illuminate\Support\Collection;
use PHPUnit\Framework\TestCase;

class RemediationCommandGeneratorTest extends TestCase
{
    public function test_generates_apt_and_ansible_commands_and_sanitizes_injection(): void
    {
        $server = new Server([
            'name' => 'prod-web-01',
            'hostname' => 'prod-web-01.internal',
            'os_distro' => 'ubuntu',
            'package_manager' => 'dpkg',
        ]);

        $criticalCve = new Cve(['severity' => 'CRITICAL']);
        $highCve = new Cve(['severity' => 'HIGH']);

        $v1 = new ServerVulnerability([
            'package_name' => 'openssl',
            'fixed_version' => '3.0.2-0ubuntu1.14',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => true,
        ]);
        $v1->setRelation('cve', $criticalCve);

        $v2 = new ServerVulnerability([
            'package_name' => 'curl',
            'fixed_version' => '7.81.0-1ubuntu1.14',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => false,
        ]);
        $v2->setRelation('cve', $highCve);

        // Malicious package name attempting command injection must be stripped
        $vMalicious = new ServerVulnerability([
            'package_name' => 'curl; rm -rf /',
            'fixed_version' => '1.0',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => true,
        ]);
        $vMalicious->setRelation('cve', $criticalCve);

        $vUnfixed = new ServerVulnerability([
            'package_name' => 'legacy-lib',
            'fixed_version' => null,
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => false,
        ]);
        $vUnfixed->setRelation('cve', $highCve);

        $generator = new RemediationCommandGenerator;
        $result = $generator->generate($server, new Collection([$v1, $v2, $vMalicious, $vUnfixed]));

        $this->assertSame('apt', $result['package_manager']);
        $this->assertSame(['curl', 'openssl'], $result['all_packages']);
        $this->assertSame(['openssl'], $result['urgent_packages']);
        $this->assertSame(['legacy-lib'], $result['unfixed_packages']);

        $this->assertSame(
            'sudo apt-get update && sudo apt-get install --only-upgrade -y curl openssl',
            $result['commands']['all']['bash']
        );
        $this->assertSame(
            'sudo apt-get update && sudo apt-get install --only-upgrade -y openssl',
            $result['commands']['urgent']['bash']
        );
        $this->assertStringContainsString('name=curl,openssl', $result['commands']['all']['ansible']);
    }

    public function test_detects_zypper_for_suse_and_apk_for_alpine(): void
    {
        $generator = new RemediationCommandGenerator;
        $cve = new Cve(['severity' => 'HIGH']);

        $v = new ServerVulnerability([
            'package_name' => 'openssl',
            'fixed_version' => '3.1.4-r6',
            'status' => ServerVulnerability::STATUS_OPEN,
            'is_kev' => false,
        ]);
        $v->setRelation('cve', $cve);

        $suse = new Server(['name' => 'suse-01', 'os_distro' => 'sles', 'package_manager' => 'rpm']);
        $alpine = new Server(['name' => 'alp-01', 'os_distro' => 'alpine', 'package_manager' => 'apk']);

        $suseResult = $generator->generate($suse, new Collection([$v]));
        $alpineResult = $generator->generate($alpine, new Collection([$v]));

        $this->assertSame('zypper', $suseResult['package_manager']);
        $this->assertStringStartsWith('sudo zypper refresh', $suseResult['commands']['all']['bash']);

        $this->assertSame('apk', $alpineResult['package_manager']);
        $this->assertStringStartsWith('sudo apk update', $alpineResult['commands']['all']['bash']);
    }
}
