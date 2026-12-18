<?php

namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        //
    }

    public function boot(): void
    {
        RateLimiter::for('osv-scanner', function (object $job): Limit {
            $perMinute = max(1, (int) config('vpspatrol.osv.rate_limit_per_minute', 30));

            return Limit::perMinute($perMinute)->by('global-osv-scanner');
        });
    }
}
