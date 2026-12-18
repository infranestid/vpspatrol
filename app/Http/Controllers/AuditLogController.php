<?php

namespace App\Http\Controllers;

use App\Models\AuditLog;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

class AuditLogController extends Controller
{
    public function index(Request $request): Response
    {
        $category = strtolower(trim($request->string('category', 'all')->toString()));
        $search = trim($request->string('search', '')->toString());

        if (! in_array($category, ['all', 'auth', 'server', 'vuln', 'user', 'alert'], true)) {
            $category = 'all';
        }

        $query = AuditLog::query()->latest('created_at')->latest('id');

        if ($category !== 'all') {
            $query->where('action', 'like', "{$category}.%");
        }

        if ($search !== '') {
            $needle = '%'.strtolower($search).'%';
            $query->where(function ($q) use ($needle): void {
                $q->whereRaw('LOWER(actor_name) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(actor_email, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(action) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(target_label, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(ip_address, \'\')) LIKE ?', [$needle]);
            });
        }

        $logs = $query->limit(200)->get()->map(fn (AuditLog $log): array => [
            'id' => $log->id,
            'actor_name' => $log->actor_name,
            'actor_email' => $log->actor_email,
            'action' => $log->action,
            'target_type' => $log->target_type,
            'target_label' => $log->target_label,
            'details' => $log->details,
            'ip_address' => $log->ip_address,
            'created_at' => $log->created_at?->toIso8601String(),
        ]);

        return Inertia::render('AuditLog/Index', [
            'logs' => $logs,
            'totalCount' => AuditLog::count(),
            'filters' => [
                'category' => $category,
                'search' => $search,
            ],
        ]);
    }

    public function exportCsv(Request $request): StreamedResponse
    {
        $category = strtolower(trim($request->string('category', 'all')->toString()));
        $search = trim($request->string('search', '')->toString());

        $query = AuditLog::query()->latest('created_at')->latest('id');

        if (in_array($category, ['auth', 'server', 'vuln', 'user', 'alert', 'token'], true)) {
            $query->where('action', 'like', "{$category}.%");
        }

        if ($search !== '') {
            $needle = '%'.strtolower($search).'%';
            $query->where(function ($q) use ($needle): void {
                $q->whereRaw('LOWER(actor_name) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(actor_email, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(action) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(target_label, \'\')) LIKE ?', [$needle])
                    ->orWhereRaw('LOWER(COALESCE(ip_address, \'\')) LIKE ?', [$needle]);
            });
        }

        $filename = 'vpspatrol-audit-log-'.now()->format('Y-m-d').'.csv';

        return response()->streamDownload(function () use ($query): void {
            $out = fopen('php://output', 'w');
            if ($out === false) {
                return;
            }
            fwrite($out, "\xEF\xBB\xBF");
            fputcsv($out, ['Timestamp', 'Actor', 'Email', 'Action', 'Target Type', 'Target', 'Details', 'IP Address']);

            $safe = static function (string $val): string {
                return $val !== '' && in_array($val[0], ['=', '+', '-', '@', "\t", "\r"], true)
                    ? "'".$val
                    : $val;
            };

            $query->chunk(500, function ($rows) use ($out, $safe): void {
                foreach ($rows as $log) {
                    fputcsv($out, [
                        $log->created_at?->toIso8601String() ?? '',
                        $safe($log->actor_name),
                        $safe((string) ($log->actor_email ?? '')),
                        $safe($log->action),
                        $safe((string) ($log->target_type ?? '')),
                        $safe((string) ($log->target_label ?? '')),
                        $log->details ? json_encode($log->details, JSON_UNESCAPED_SLASHES) : '',
                        $safe((string) ($log->ip_address ?? '')),
                    ]);
                }
            });

            fclose($out);
        }, $filename, [
            'Content-Type' => 'text/csv; charset=UTF-8',
        ]);
    }
}
