<?php

use App\Http\Controllers\Api\V1\EnrollController;
use App\Http\Controllers\Api\V1\IngestController;
use App\Http\Controllers\Api\V1\IntegrationApiController;
use Illuminate\Support\Facades\Route;

Route::prefix('v1')->group(function (): void {
    // Public lightweight health check for Docker / Uptime Kuma
    Route::get('/health', [IntegrationApiController::class, 'health'])
        ->middleware('throttle:60,1')
        ->name('api.v1.health');

    // Fleet auto-enrollment (protected by VPSPATROL_ENROLLMENT_KEY + rate limit)
    Route::post('/enroll', EnrollController::class)
        ->middleware('throttle:30,1')
        ->name('api.v1.enroll');

    // Sanctum-authenticated endpoints
    Route::middleware('auth:sanctum')->group(function (): void {
        // Agent ingest (per-server Sanctum token, rate-limited per server/IP)
        Route::post('/ingest', IngestController::class)
            ->middleware('throttle:120,1')
            ->name('api.v1.ingest');

        // Read-only integration API (User Personal API token)
        Route::middleware('throttle:60,1')->group(function (): void {
            Route::get('/summary', [IntegrationApiController::class, 'summary'])->name('api.v1.summary');
            Route::get('/servers', [IntegrationApiController::class, 'servers'])->name('api.v1.servers');
            Route::get('/vulnerabilities', [IntegrationApiController::class, 'vulnerabilities'])->name('api.v1.vulnerabilities');
        });
    });
});
