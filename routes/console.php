<?php

use App\Models\Server;
use App\Services\CyberRiskIndexService;
use Illuminate\Support\Facades\Schedule;

// Sync CISA Known Exploited Vulnerabilities (KEV) catalog every 6 hours
Schedule::command('app:sync-cisa-kev')
    ->everySixHours()
    ->withoutOverlapping()
    ->onOneServer();

// Sync local OSV.dev offline mirror twice daily for all active server ecosystems
Schedule::command('app:sync-osv-mirror')
    ->twiceDaily(2, 14)
    ->withoutOverlapping()
    ->onOneServer();

// Sync FIRST.org EPSS (Exploit Prediction Scoring System) scores daily
Schedule::command('app:sync-epss')
    ->dailyAt('03:30')
    ->withoutOverlapping()
    ->onOneServer();

// Mark servers offline if they have not checked in within the configured threshold
Schedule::call(function (): void {
    $thresholdMinutes = (int) config('vpspatrol.server_offline_minutes', 420);

    Server::where('status', 'online')
        ->where('last_seen_at', '<', now()->subMinutes($thresholdMinutes))
        ->update(['status' => 'offline']);
})->everyFiveMinutes()->name('vpspatrol:mark-offline-servers')->withoutOverlapping();

// Record daily Cyber Risk Index snapshot for historical trend chart
Schedule::call(function (): void {
    app(CyberRiskIndexService::class)->recordDailySnapshot();
})->dailyAt('23:55')->name('vpspatrol:record-risk-snapshot')->withoutOverlapping();
