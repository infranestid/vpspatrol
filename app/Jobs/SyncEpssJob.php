<?php

namespace App\Jobs;

use App\Services\EpssEnrichmentService;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

class SyncEpssJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 2;

    public int $timeout = 180;

    public int $uniqueFor = 300;

    public function __construct(
        public readonly bool $forceAll = false
    ) {}

    public function uniqueId(): string
    {
        return 'sync-epss-catalog';
    }

    public function handle(EpssEnrichmentService $epssService): void
    {
        $epssService->syncAllStale(24, $this->forceAll);
    }
}
