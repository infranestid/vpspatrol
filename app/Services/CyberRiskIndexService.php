<?php

namespace App\Services;

use App\Models\RiskSnapshot;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Support\Facades\Schema;

class CyberRiskIndexService
{
    /**
     * Compute real-time Cyber Risk Index (0.0 - 100.0) across 3 weighted categories:
     *  - Exposure (45%): severity-weighted open vulnerability density & vulnerable host ratio
     *  - Exploitability / Attack (35%): CISA KEV active exploitation + extreme CVSS (>=9.5)
     *  - Fleet Hygiene (20%): offline/stale hosts, failed scans, and aged unpatched critical CVEs
     *
     * @return array<string, mixed>
     */
    public function calculateCurrent(): array
    {
        $servers = Server::all([
            'id',
            'status',
            'scan_status',
            'last_seen_at',
            'critical_count',
            'high_count',
            'medium_count',
            'low_count',
            'kev_count',
            'reboot_required',
            'firewall_active',
            'ssh_root_login',
        ]);

        $totalServers = $servers->count();

        if ($totalServers === 0) {
            return [
                'overall_score' => 0.0,
                'level' => 'Low',
                'total_servers' => 0,
                'vulnerable_servers' => 0,
                'open_cves' => 0,
                'kev_findings' => 0,
                'subindexes' => $this->formatSubindexes(0.0, 0.0, 0.0),
            ];
        }

        $vulnerableServers = 0;
        $offlineServers = 0;
        $failedScans = 0;
        $rebootPendingServers = 0;
        $firewallOffServers = 0;
        $sshRootOpenServers = 0;
        $totalCritical = 0;
        $totalHigh = 0;
        $totalMedium = 0;
        $totalLow = 0;
        $totalKev = 0;
        $weightedSum = 0.0;

        foreach ($servers as $server) {
            $c = (int) $server->critical_count;
            $h = (int) $server->high_count;
            $m = (int) $server->medium_count;
            $l = (int) $server->low_count;
            $k = (int) $server->kev_count;

            if (($c + $h + $m + $l) > 0) {
                $vulnerableServers++;
            }
            if (! $server->isOnline()) {
                $offlineServers++;
            }
            if ($server->scan_status === 'failed') {
                $failedScans++;
            }
            if ($server->reboot_required) {
                $rebootPendingServers++;
            }
            if ($server->firewall_active === false) {
                $firewallOffServers++;
            }
            if (strtolower((string) $server->ssh_root_login) === 'yes') {
                $sshRootOpenServers++;
            }

            $totalCritical += $c;
            $totalHigh += $h;
            $totalMedium += $m;
            $totalLow += $l;
            $totalKev += $k;

            $weightedSum += ($c * 12.0) + ($h * 4.0) + ($m * 1.2) + ($l * 0.3);
        }

        $openCves = $totalCritical + $totalHigh + $totalMedium + $totalLow;

        // 1. Exposure Subindex (0 - 100)
        $avgWeightedPerServer = $weightedSum / $totalServers;
        $densityComponent = 100.0 * (1.0 - exp(-$avgWeightedPerServer / 85.0));
        $vulnerableRatioComponent = ($vulnerableServers / $totalServers) * 100.0;
        $exposureScore = round(min(100.0, ($densityComponent * 0.75) + ($vulnerableRatioComponent * 0.25)), 1);

        // 2. Exploitability / Attack Subindex (0 - 100)
        $ransomwareKevCount = ServerVulnerability::activeRisk()
            ->where('is_kev', true)
            ->whereHas('cve', fn ($q) => $q->where('kev_ransomware_use', 'Known'))
            ->count();

        $extremeCvssCount = ServerVulnerability::activeRisk()
            ->whereHas('cve', fn ($q) => $q->where('cvss_score', '>=', 9.5))
            ->count();

        $highEpssCount = ServerVulnerability::activeRisk()
            ->whereHas('cve', fn ($q) => $q->where('epss_score', '>=', 0.50))
            ->count();

        if ($totalKev > 0) {
            $exploitabilityScore = round(min(
                100.0,
                55.0 + ($totalKev * 14.0) + ($ransomwareKevCount * 15.0) + ($highEpssCount * 2.0)
            ), 1);
        } else {
            // No CISA KEV, but high EPSS (>=50%) or extreme CVSS (>=9.5) still carries elevated attack risk
            $exploitabilityScore = round(min(55.0, ($extremeCvssCount * 4.5) + ($highEpssCount * 6.0)), 1);
        }

        // 3. Fleet Hygiene / Configuration Subindex (0 - 100)
        $offlineRatio = $offlineServers / $totalServers;
        $failedRatio = $failedScans / $totalServers;

        $staleCriticalCount = ServerVulnerability::activeRisk()
            ->where('detected_at', '<', now()->subDays(7))
            ->whereHas('cve', fn ($q) => $q->where('severity', 'CRITICAL'))
            ->count();

        $stalePenalty = min(35.0, $staleCriticalCount * 5.0);
        $rebootPenalty = ($rebootPendingServers / $totalServers) * 15.0;
        $firewallPenalty = ($firewallOffServers / $totalServers) * 15.0;
        $sshRootPenalty = ($sshRootOpenServers / $totalServers) * 10.0;

        $hygieneScore = round(min(
            100.0,
            ($offlineRatio * 45.0)
            + ($failedRatio * 20.0)
            + $stalePenalty
            + $rebootPenalty
            + $firewallPenalty
            + $sshRootPenalty
        ), 1);

        // Weighted Overall Cyber Risk Index (0.0 - 100.0)
        $overallScore = round(
            ($exposureScore * 0.45) + ($exploitabilityScore * 0.35) + ($hygieneScore * 0.20),
            1
        );

        return [
            'overall_score' => $overallScore,
            'level' => self::riskLevel($overallScore),
            'total_servers' => $totalServers,
            'vulnerable_servers' => $vulnerableServers,
            'open_cves' => $openCves,
            'kev_findings' => $totalKev,
            'subindexes' => $this->formatSubindexes($exposureScore, $exploitabilityScore, $hygieneScore),
        ];
    }

    /**
     * Persist today's risk index snapshot into `risk_snapshots` (upsert by date).
     */
    public function recordDailySnapshot(): ?RiskSnapshot
    {
        if (! Schema::hasTable('risk_snapshots')) {
            return null;
        }

        $calc = $this->calculateCurrent();

        $snapshot = RiskSnapshot::updateOrCreate(
            ['recorded_on' => now()->toDateString()],
            [
                'overall_score' => $calc['overall_score'],
                'exposure_score' => $calc['subindexes']['exposure']['score'],
                'exploitability_score' => $calc['subindexes']['exploitability']['score'],
                'hygiene_score' => $calc['subindexes']['hygiene']['score'],
                'total_servers' => $calc['total_servers'],
                'vulnerable_servers' => $calc['vulnerable_servers'],
                'open_cves' => $calc['open_cves'],
                'kev_findings' => $calc['kev_findings'],
            ]
        );

        FleetCacheService::flush();

        return $snapshot;
    }

    /**
     * Build complete Dashboard payload: current score, 3 contributing categories, and 30-day history.
     *
     * @return array<string, mixed>
     */
    public function getDashboardPayload(int $days = 30): array
    {
        $current = $this->calculateCurrent();
        $today = now()->toDateString();
        $history = [];

        if (Schema::hasTable('risk_snapshots')) {
            $snapshots = RiskSnapshot::where('recorded_on', '>=', now()->subDays($days)->toDateString())
                ->orderBy('recorded_on')
                ->get();

            foreach ($snapshots as $snap) {
                $dateStr = $snap->recorded_on->toDateString();
                $history[$dateStr] = [
                    'date' => $dateStr,
                    'label' => $snap->recorded_on->format('m-d'),
                    'overall' => $snap->overall_score,
                    'exposure' => $snap->exposure_score,
                    'exploitability' => $snap->exploitability_score,
                    'hygiene' => $snap->hygiene_score,
                ];
            }
        }

        // Always reflect live score as today's latest point
        $history[$today] = [
            'date' => $today,
            'label' => now()->format('m-d'),
            'overall' => $current['overall_score'],
            'exposure' => $current['subindexes']['exposure']['score'],
            'exploitability' => $current['subindexes']['exploitability']['score'],
            'hygiene' => $current['subindexes']['hygiene']['score'],
        ];

        $points = array_values($history);

        // If only 1 day exists so far, add a baseline point yesterday so the trend line renders cleanly
        if (count($points) === 1) {
            $yesterday = now()->subDay();
            array_unshift($points, [
                'date' => $yesterday->toDateString(),
                'label' => $yesterday->format('m-d'),
                'overall' => $current['overall_score'],
                'exposure' => $current['subindexes']['exposure']['score'],
                'exploitability' => $current['subindexes']['exploitability']['score'],
                'hygiene' => $current['subindexes']['hygiene']['score'],
            ]);
        }

        return [
            'current' => $current,
            'history' => $points,
        ];
    }

    public static function riskLevel(float $score): string
    {
        return match (true) {
            $score >= 70.0 => 'High',
            $score >= 30.0 => 'Medium',
            default => 'Low',
        };
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    protected function formatSubindexes(float $exposure, float $exploitability, float $hygiene): array
    {
        return [
            'exposure' => [
                'key' => 'exposure',
                'label' => 'Exposure',
                'weight' => 45,
                'score' => $exposure,
                'level' => self::riskLevel($exposure),
                'description' => 'Open CVE severity density & vulnerable server ratio',
            ],
            'exploitability' => [
                'key' => 'exploitability',
                'label' => 'Attack / KEV',
                'weight' => 35,
                'score' => $exploitability,
                'level' => self::riskLevel($exploitability),
                'description' => 'CISA Known Exploited Vulnerabilities & CVSS ≥ 9.5',
            ],
            'hygiene' => [
                'key' => 'hygiene',
                'label' => 'Security Hygiene',
                'weight' => 20,
                'score' => $hygiene,
                'level' => self::riskLevel($hygiene),
                'description' => 'Offline hosts, failed scans & aged critical patches',
            ],
        ];
    }
}
