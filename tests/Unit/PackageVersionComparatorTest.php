<?php

namespace Tests\Unit;

use App\Services\PackageVersionComparator;
use PHPUnit\Framework\TestCase;

class PackageVersionComparatorTest extends TestCase
{
    private PackageVersionComparator $comparator;

    protected function setUp(): void
    {
        parent::setUp();
        $this->comparator = new PackageVersionComparator;
    }

    public function test_compares_ubuntu_dpkg_versions_and_epochs(): void
    {
        $this->assertSame(-1, $this->comparator->compare('3.0.2-0ubuntu1.10', '3.0.2-0ubuntu1.14'));
        $this->assertSame(1, $this->comparator->compare('3.0.2-0ubuntu1.15', '3.0.2-0ubuntu1.14'));
        $this->assertSame(0, $this->comparator->compare('3.0.2-0ubuntu1.14', '3.0.2-0ubuntu1.14'));

        // Epoch comparison (1:8.9p1 > 9.0p1 without epoch)
        $this->assertSame(1, $this->comparator->compare('1:8.9p1-3ubuntu0.4', '9.0p1-1'));
        $this->assertSame(-1, $this->comparator->compare('1:8.9p1-3ubuntu0.4', '1:8.9p1-3ubuntu0.10'));
    }

    public function test_handles_debian_tilde_prerelease_sorting(): void
    {
        // In dpkg rules, '~' sorts before end-of-string (1.0~beta1 < 1.0)
        $this->assertSame(-1, $this->comparator->compare('1.0~beta1-1', '1.0-1'));
        $this->assertSame(1, $this->comparator->compare('1.0-1', '1.0~rc1-1'));
    }

    public function test_compares_alpine_apk_revisions(): void
    {
        $this->assertSame(-1, $this->comparator->compare('3.1.4-r5', '3.1.4-r6'));
        $this->assertSame(-1, $this->comparator->compare('3.1.4-r5', '3.1.4-r10'));
        $this->assertSame(1, $this->comparator->compare('3.1.5-r0', '3.1.4-r9'));
    }

    public function test_evaluates_affected_ranges_and_exact_versions(): void
    {
        $this->assertTrue($this->comparator->isAffected('7.81.0-1ubuntu1.13', '0', '7.81.0-1ubuntu1.14'));
        $this->assertFalse($this->comparator->isAffected('7.81.0-1ubuntu1.14', '0', '7.81.0-1ubuntu1.14'));
        $this->assertFalse($this->comparator->isAffected('7.81.0-1ubuntu1.16', '0', '7.81.0-1ubuntu1.14'));

        // Introduced without fixed version -> still affected
        $this->assertTrue($this->comparator->isAffected('2.0.1-1', '2.0.0-1', null));

        // Exact version list match
        $this->assertTrue($this->comparator->isAffected('1.2.3-r1', null, null, ['1.2.3-r0', '1.2.3-r1']));
    }
}
