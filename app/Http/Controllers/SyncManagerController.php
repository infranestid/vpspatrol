<?php

namespace App\Http\Controllers;

use App\Jobs\SyncCisaKevJob;
use App\Jobs\SyncEpssJob;
use App\Jobs\SyncOsvMirrorJob;
use App\Models\OsvAdvisory;
use App\Models\OsvMirrorSync;
use App\Models\Server;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

class SyncManagerController extends Controller
{
    public const SUPPORTED_ECOSYSTEMS = [
        'Ubuntu:26.04:LTS',
        'Ubuntu:24.04:LTS',
        'Ubuntu:22.04:LTS',
        'Ubuntu:20.04:LTS',
        'Debian:13',
        'Debian:12',
        'Debian:11',
        'Alpine:v3.21',
        'Alpine:v3.20',
        'Alpine:v3.19',
        'Rocky Linux:9',
        'AlmaLinux:9',
        'SUSE',
        'openSUSE',
        'Azure Linux',
        'Mageia:9',
        'Wolfi',
        'Chainguard',
    ];

    public function syncCisaKev(): RedirectResponse
    {
        SyncCisaKevJob::dispatch();

        return back()->with('success', 'CISA KEV catalog sync has been queued in the background.');
    }

    public function syncEpss(Request $request): RedirectResponse
    {
        SyncEpssJob::dispatch($request->boolean('force', false));

        return back()->with('success', 'FIRST.org EPSS score sync has been queued in the background.');
    }

    public function syncOsvMirror(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'ecosystem' => ['required', 'string', 'max:64', 'regex:/^[A-Za-z0-9 .:_\/-]+$/'],
            'force' => ['nullable', 'boolean'],
        ]);

        $ecosystem = trim($validated['ecosystem']);
        $force = (bool) ($validated['force'] ?? false);

        OsvMirrorSync::updateOrCreate(
            ['ecosystem' => $ecosystem],
            [
                'status' => 'queued',
                'last_error' => null,
            ]
        );

        SyncOsvMirrorJob::dispatch($ecosystem, $force);

        return back()->with('success', "Local OSV mirror sync for [{$ecosystem}] has been queued.");
    }

    public function syncAllOsvMirrors(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'scope' => ['required', 'in:fleet,all'],
            'force' => ['nullable', 'boolean'],
        ]);

        $scope = $validated['scope'];
        $force = (bool) ($validated['force'] ?? false);

        if ($scope === 'fleet') {
            $ecosystems = Server::all()
                ->map(fn (Server $s) => $s->resolveOsvEcosystem())
                ->filter()
                ->unique()
                ->values()
                ->all();

            if (empty($ecosystems)) {
                return back()->with(
                    'error',
                    'No registered servers with a detected OS ecosystem yet. Use "Sync All (16)" or register a server first.'
                );
            }
        } else {
            $ecosystems = self::SUPPORTED_ECOSYSTEMS;
        }

        foreach ($ecosystems as $ecosystem) {
            OsvMirrorSync::updateOrCreate(
                ['ecosystem' => $ecosystem],
                [
                    'status' => 'queued',
                    'last_error' => null,
                ]
            );

            SyncOsvMirrorJob::dispatch($ecosystem, $force);
        }

        $count = count($ecosystems);
        $label = $scope === 'fleet' ? 'active fleet' : 'all supported';

        return back()->with(
            'success',
            "Queued {$count} OSV mirror(s) ({$label}) in the background Redis queue."
        );
    }

    public function destroyOsvMirror(OsvMirrorSync $mirror): RedirectResponse
    {
        $ecosystem = $mirror->ecosystem;

        // Cascades to osv_affected_packages via FK
        OsvAdvisory::where('ecosystem_group', $ecosystem)->delete();
        $mirror->delete();

        return back()->with('success', "Local OSV mirror [{$ecosystem}] removed to free PostgreSQL storage.");
    }
}
