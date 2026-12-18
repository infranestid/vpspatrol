<?php

namespace App\Console\Commands;

use App\Models\CisaKev;
use App\Models\Cve;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Http;

class SyncCisaKevCommand extends Command
{
    protected $signature = 'app:sync-cisa-kev';

    protected $description = 'Synchronize the CISA Known Exploited Vulnerabilities (KEV) JSON catalog into the local database.';

    public function handle(): int
    {
        $feedUrl = (string) config('vpspatrol.cisa_kev.feed_url');
        $timeout = (int) config('vpspatrol.cisa_kev.timeout', 30);

        $this->info("Fetching CISA KEV catalog from {$feedUrl} ...");

        $response = Http::timeout($timeout)->acceptJson()->get($feedUrl);

        if ($response->failed()) {
            $this->error("Failed to fetch CISA KEV catalog (HTTP {$response->status()}).");

            return self::FAILURE;
        }

        $vulnerabilities = $response->json('vulnerabilities');
        if (! is_array($vulnerabilities)) {
            $this->error('Unexpected CISA KEV payload format: missing vulnerabilities array.');

            return self::FAILURE;
        }

        $now = now();
        $rows = [];
        $kevCveIds = [];

        foreach ($vulnerabilities as $item) {
            $cveId = strtoupper(trim((string) ($item['cveID'] ?? '')));
            if ($cveId === '') {
                continue;
            }

            $kevCveIds[] = $cveId;
            $rows[] = [
                'cve_id' => $cveId,
                'vendor_project' => $item['vendorProject'] ?? null,
                'product' => $item['product'] ?? null,
                'vulnerability_name' => $item['vulnerabilityName'] ?? null,
                'short_description' => $item['shortDescription'] ?? null,
                'required_action' => $item['requiredAction'] ?? null,
                'known_ransomware_campaign_use' => $item['knownRansomwareCampaignUse'] ?? null,
                'date_added' => $item['dateAdded'] ?? null,
                'due_date' => $item['dueDate'] ?? null,
                'notes' => $item['notes'] ?? null,
                'cwes' => isset($item['cwes']) ? json_encode($item['cwes']) : null,
                'created_at' => $now,
                'updated_at' => $now,
            ];
        }

        foreach (array_chunk($rows, 500) as $chunk) {
            CisaKev::upsert(
                $chunk,
                ['cve_id'],
                [
                    'vendor_project',
                    'product',
                    'vulnerability_name',
                    'short_description',
                    'required_action',
                    'known_ransomware_campaign_use',
                    'date_added',
                    'due_date',
                    'notes',
                    'cwes',
                    'updated_at',
                ]
            );
        }

        // Backfill KEV flags on existing cached CVEs and open server vulnerabilities
        $matchingCveIds = Cve::whereIn('cve_id', $kevCveIds)->pluck('id', 'cve_id');

        if ($matchingCveIds->isNotEmpty()) {
            $kevsByCve = CisaKev::whereIn('cve_id', $matchingCveIds->keys())->get()->keyBy('cve_id');

            foreach ($matchingCveIds as $cveCode => $cvePrimaryId) {
                $kev = $kevsByCve->get($cveCode);
                Cve::where('id', $cvePrimaryId)->update([
                    'is_kev' => true,
                    'kev_added_date' => $kev?->date_added,
                    'kev_due_date' => $kev?->due_date,
                    'kev_ransomware_use' => $kev?->known_ransomware_campaign_use,
                ]);
            }

            ServerVulnerability::whereIn('cve_id', $matchingCveIds->values())
                ->where('is_kev', false)
                ->update(['is_kev' => true]);

            $affectedServerIds = ServerVulnerability::whereIn('cve_id', $matchingCveIds->values())
                ->where('status', ServerVulnerability::STATUS_OPEN)
                ->distinct()
                ->pluck('server_id');

            Server::whereIn('id', $affectedServerIds)->each(
                fn (Server $server) => $server->recalculateVulnerabilityCounters()
            );
        }

        $count = count($rows);
        $this->info("Synchronized {$count} CISA KEV records successfully.");

        return self::SUCCESS;
    }
}
