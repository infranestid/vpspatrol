<?php

namespace App\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Log;

class SyncCisaKevJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 2;

    public int $timeout = 180;

    public int $uniqueFor = 120;

    public function uniqueId(): string
    {
        return 'sync-cisa-kev';
    }

    public function handle(): void
    {
        $exitCode = Artisan::call('app:sync-cisa-kev');

        Log::info('SyncCisaKevJob finished', [
            'exit_code' => $exitCode,
            'output' => trim(Artisan::output()),
        ]);
    }
}
