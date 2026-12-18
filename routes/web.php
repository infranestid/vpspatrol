<?php

use App\Http\Controllers\AlertChannelController;
use App\Http\Controllers\AuditLogController;
use App\Http\Controllers\Auth\AuthController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\DeployGuideController;
use App\Http\Controllers\ReportController;
use App\Http\Controllers\ServerController;
use App\Http\Controllers\SettingsController;
use App\Http\Controllers\SyncManagerController;
use App\Http\Controllers\VulnerabilityExplorerController;
use Illuminate\Support\Facades\Route;

// Authentication & First-Run Self-Hosted Admin Setup
Route::middleware('guest')->group(function (): void {
    Route::get('/login', [AuthController::class, 'showLogin'])->name('login');
    Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:10,1');
    Route::get('/setup', [AuthController::class, 'showSetup'])->name('setup');
    Route::post('/setup', [AuthController::class, 'setup'])->middleware('throttle:5,1');
});

Route::post('/logout', [AuthController::class, 'logout'])
    ->middleware('auth')
    ->name('logout');

// Protected Dashboard & Fleet Management Routes
Route::middleware('auth')->group(function (): void {
    Route::get('/', DashboardController::class)->name('dashboard');
    Route::get('/deploy', DeployGuideController::class)->name('deploy.index');
    Route::get('/audit-log', [AuditLogController::class, 'index'])->name('audit-log.index');
    Route::get('/audit-log/export.csv', [AuditLogController::class, 'exportCsv'])->name('audit-log.csv');

    Route::prefix('vulnerabilities')->name('vulnerabilities.')->group(function (): void {
        Route::get('/', [VulnerabilityExplorerController::class, 'index'])->name('index');
        Route::patch('/{vulnerability}/triage', [VulnerabilityExplorerController::class, 'triage'])->name('triage');
        Route::patch('/cve/{cve}/bulk-triage', [VulnerabilityExplorerController::class, 'bulkTriageByCve'])->name('bulk-triage');
    });

    Route::prefix('sync')->name('sync.')->middleware('admin')->group(function (): void {
        Route::post('/cisa-kev', [SyncManagerController::class, 'syncCisaKev'])->name('cisa-kev');
        Route::post('/epss', [SyncManagerController::class, 'syncEpss'])->name('epss');
        Route::post('/osv-mirror', [SyncManagerController::class, 'syncOsvMirror'])->name('osv-mirror');
        Route::post('/osv-mirror/all', [SyncManagerController::class, 'syncAllOsvMirrors'])->name('osv-mirror.all');
        Route::delete('/osv-mirror/{mirror}', [SyncManagerController::class, 'destroyOsvMirror'])->name('osv-mirror.destroy');
    });

    Route::prefix('settings')->name('settings.')->group(function (): void {
        Route::get('/', [SettingsController::class, 'index'])->name('index');
        Route::put('/password', [SettingsController::class, 'updatePassword'])->name('password.update');
        Route::post('/tokens', [SettingsController::class, 'storeApiToken'])->name('tokens.store');
        Route::delete('/tokens/{tokenId}', [SettingsController::class, 'destroyApiToken'])->name('tokens.destroy');

        Route::middleware('admin')->group(function (): void {
            Route::post('/users', [SettingsController::class, 'storeUser'])->name('users.store');
            Route::patch('/users/{user}/role', [SettingsController::class, 'updateUserRole'])->name('users.role');
            Route::delete('/users/{user}', [SettingsController::class, 'destroyUser'])->name('users.destroy');
            Route::post('/cache/flush', [SettingsController::class, 'flushCache'])->name('cache.flush');
        });
    });

    Route::prefix('reports')->name('reports.')->group(function (): void {
        Route::get('/vulnerabilities.csv', [ReportController::class, 'exportCsv'])->name('csv');
        Route::get('/executive', [ReportController::class, 'executive'])->name('executive');
    });

    Route::prefix('alerts')->name('alerts.')->group(function (): void {
        Route::get('/', [AlertChannelController::class, 'index'])->name('index');
        Route::post('/', [AlertChannelController::class, 'store'])->name('store');
        Route::patch('/{alertChannel}/toggle', [AlertChannelController::class, 'toggle'])->name('toggle');
        Route::post('/{alertChannel}/test', [AlertChannelController::class, 'test'])->name('test');
        Route::delete('/{alertChannel}', [AlertChannelController::class, 'destroy'])->name('destroy');
    });

    Route::prefix('servers')->name('servers.')->group(function (): void {
        Route::get('/', [ServerController::class, 'index'])->name('index');
        Route::post('/', [ServerController::class, 'store'])->middleware('admin')->name('store');
        Route::get('/{server}', [ServerController::class, 'show'])->name('show');
        Route::get('/{server}/sbom.json', [ServerController::class, 'exportSbom'])->name('sbom');
        Route::put('/{server}', [ServerController::class, 'update'])->middleware('admin')->name('update');
        Route::delete('/{server}', [ServerController::class, 'destroy'])->middleware('admin')->name('destroy');

        Route::post('/{server}/token', [ServerController::class, 'regenerateToken'])->middleware('admin')->name('token.regenerate');
        Route::post('/{server}/scan', [ServerController::class, 'triggerScan'])->name('scan');
        Route::patch('/{server}/vulnerabilities/{vulnerability}', [ServerController::class, 'updateVulnerabilityStatus'])
            ->name('vulnerabilities.update');
    });
});
