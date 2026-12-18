<?php

namespace App\Http\Middleware;

use App\Services\FleetCacheService;
use Illuminate\Http\Request;
use Inertia\Middleware;

class HandleInertiaRequests extends Middleware
{
    protected $rootView = 'app';

    public function version(Request $request): ?string
    {
        return parent::version($request);
    }

    public function share(Request $request): array
    {
        return [
            ...parent::share($request),
            'appName' => config('app.name', 'VPSPatrol'),
            'edition' => config('vpspatrol.edition', 'selfhost'),
            'auth' => [
                'user' => fn () => $request->user()
                    ? [
                        'id' => $request->user()->id,
                        'name' => $request->user()->name,
                        'email' => $request->user()->email,
                        'role' => $request->user()->role ?? 'admin',
                        'is_admin' => $request->user()->isAdmin(),
                    ]
                    : null,
            ],
            'sidebarStats' => fn () => $request->user()
                ? app(FleetCacheService::class)->getSidebarStats()
                : null,
            'flash' => [
                'success' => fn () => $request->session()->get('success'),
                'error' => fn () => $request->session()->get('error'),
                'generatedToken' => fn () => $request->session()->get('generatedToken'),
                'generatedServerId' => fn () => $request->session()->get('generatedServerId'),
                'generatedApiToken' => fn () => $request->session()->get('generatedApiToken'),
            ],
        ];
    }
}
