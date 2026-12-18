<?php

namespace App\Jobs;

use App\Models\OsvMirrorSync;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Log;
use Throwable;

class SyncOsvMirrorJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 2;

    public int $timeout = 900;

    public int $uniqueFor = 600;

    public function __construct(
        public readonly string $ecosystem,
        public readonly bool $force = false
    ) {}

    public function uniqueId(): string
    {
        return 'sync-osv-mirror-'.sha1($this->ecosystem);
    }

    public function handle(): void
    {
        try {
            $params = [
                'ecosystems' => [$this->ecosystem],
            ];
            if ($this->force) {
                $params['--force'] = true;
            }

            $exitCode = Artisan::call('app:sync-osv-mirror', $params);

            Log::info('SyncOsvMirrorJob finished', [
                'ecosystem' => $this->ecosystem,
                'exit_code' => $exitCode,
                'output' => trim(Artisan::output()),
            ]);
        } catch (Throwable $e) {
            OsvMirrorSync::where('ecosystem', $this->ecosystem)->update([
                'status' => 'failed',
                'last_error' => mb_substr($e->getMessage(), 0, 500),
            ]);

            throw $e;
        }
    }
}
