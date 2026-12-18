<?php

namespace App\Console\Commands;

use App\Services\EpssEnrichmentService;
use Illuminate\Console\Command;

class SyncEpssCommand extends Command
{
    protected $signature = 'app:sync-epss {--all : Re-sync all CVEs even if scored within the last 24 hours}';

    protected $description = 'Sync Exploit Prediction Scoring System (EPSS) scores from FIRST.org for local CVEs';

    public function handle(EpssEnrichmentService $epssService): int
    {
        $forceAll = (bool) $this->option('all');
        $this->info('Syncing EPSS scores from FIRST.org...');

        $result = $epssService->syncAllStale(24, $forceAll);

        $this->info(sprintf(
            'EPSS sync completed: %d requested, %d updated, %d failed batch(es).',
            $result['requested'],
            $result['updated'],
            $result['failed_batches']
        ));

        return $result['failed_batches'] > 0 && $result['updated'] === 0
            ? self::FAILURE
            : self::SUCCESS;
    }
}
