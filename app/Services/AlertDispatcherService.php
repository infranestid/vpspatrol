<?php

namespace App\Services;

use App\Models\AlertChannel;
use App\Models\Server;
use App\Models\ServerVulnerability;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

class AlertDispatcherService
{
    /**
     * Send one aggregated anti-spam digest per active channel for newly detected
     * un-alerted open vulnerabilities on a server.
     */
    public function notifyServerFindings(Server $server): int
    {
        $channels = AlertChannel::active()->get();
        if ($channels->isEmpty()) {
            return 0;
        }

        $unalerted = $server->openVulnerabilities()
            ->with('cve')
            ->whereNull('alerted_at')
            ->get();

        if ($unalerted->isEmpty()) {
            return 0;
        }

        $notifiedVulnIds = [];
        $sentCount = 0;

        foreach ($channels as $channel) {
            if (! $channel->matchesServerScope($server)) {
                continue;
            }

            $matching = $this->filterForChannel($unalerted, $channel);

            if ($matching->isEmpty()) {
                continue;
            }

            try {
                $this->dispatchDigest($channel, $server, $matching);

                $channel->update([
                    'last_sent_at' => now(),
                    'last_error' => null,
                ]);

                foreach ($matching as $vuln) {
                    $notifiedVulnIds[$vuln->id] = true;
                }
                $sentCount++;
            } catch (Throwable $e) {
                $channel->update([
                    'last_error' => mb_substr($e->getMessage(), 0, 500),
                ]);

                Log::warning('Failed to dispatch VPSPatrol alert', [
                    'channel_id' => $channel->id,
                    'channel_type' => $channel->type,
                    'server_id' => $server->id,
                    'error' => $e->getMessage(),
                ]);
            }
        }

        if (! empty($notifiedVulnIds)) {
            ServerVulnerability::whereIn('id', array_keys($notifiedVulnIds))
                ->update(['alerted_at' => now()]);
        }

        return $sentCount;
    }

    /**
     * Send a test notification to verify channel credentials & connectivity.
     *
     * @return array{ok: bool, message: string}
     */
    public function sendTestAlert(AlertChannel $channel): array
    {
        try {
            $appUrl = rtrim((string) config('app.url', 'http://localhost:8000'), '/');

            if ($channel->type === AlertChannel::TYPE_TELEGRAM) {
                $text = implode("\n", [
                    '🛡️ <b>VPSPatrol — Test Alert</b>',
                    '',
                    'Koneksi bot Telegram berhasil terverifikasi!',
                    '• Channel: <code>'.e($channel->name).'</code>',
                    '• Filter: <code>'.e(strtoupper($channel->min_severity)).'</code>',
                    '• Portal: '.e($appUrl),
                ]);

                $this->sendTelegram($channel, $text);
            } elseif ($channel->type === AlertChannel::TYPE_DISCORD) {
                $this->sendDiscord($channel, [
                    'username' => 'VPSPatrol',
                    'embeds' => [[
                        'title' => '🛡️ VPSPatrol — Test Alert',
                        'description' => 'Koneksi Discord Webhook berhasil terverifikasi dan siap menerima notifikasi CVE & CISA KEV.',
                        'color' => 0x06B6D4,
                        'fields' => [
                            ['name' => 'Channel', 'value' => $channel->name, 'inline' => true],
                            ['name' => 'Filter', 'value' => strtoupper($channel->min_severity), 'inline' => true],
                        ],
                        'footer' => ['text' => 'VPSPatrol DevSecOps Radar'],
                        'timestamp' => now()->toIso8601String(),
                    ]],
                ]);
            } else {
                $this->sendWebhook($channel, [
                    'event' => 'vpspatrol.test',
                    'channel' => $channel->name,
                    'message' => 'VPSPatrol webhook test succeeded.',
                    'timestamp' => now()->toIso8601String(),
                ]);
            }

            $channel->update([
                'last_sent_at' => now(),
                'last_error' => null,
            ]);

            return ['ok' => true, 'message' => "Test alert sent to '{$channel->name}'."];
        } catch (Throwable $e) {
            $channel->update(['last_error' => mb_substr($e->getMessage(), 0, 500)]);

            return ['ok' => false, 'message' => $e->getMessage()];
        }
    }

    /**
     * @param  Collection<int, ServerVulnerability>  $vulns
     * @return Collection<int, ServerVulnerability>
     */
    protected function filterForChannel(Collection $vulns, AlertChannel $channel): Collection
    {
        return $vulns
            ->filter(function (ServerVulnerability $v) use ($channel): bool {
                if ($channel->notify_on_kev && $v->is_kev) {
                    return true;
                }

                $sev = strtoupper((string) ($v->cve?->severity ?? 'UNKNOWN'));

                return match ($channel->min_severity) {
                    AlertChannel::SEVERITY_KEV_ONLY => $v->is_kev,
                    AlertChannel::SEVERITY_CRITICAL => $sev === 'CRITICAL',
                    AlertChannel::SEVERITY_HIGH => in_array($sev, ['CRITICAL', 'HIGH'], true),
                    default => $sev === 'CRITICAL',
                };
            })
            ->sortByDesc(fn (ServerVulnerability $v) => [
                $v->is_kev ? 1 : 0,
                $v->cve?->cvss_score ?? -1,
            ])
            ->values();
    }

    /**
     * @param  Collection<int, ServerVulnerability>  $findings
     */
    protected function dispatchDigest(AlertChannel $channel, Server $server, Collection $findings): void
    {
        $kevCount = $findings->where('is_kev', true)->count();
        $criticalCount = $findings->filter(fn ($v) => strtoupper((string) $v->cve?->severity) === 'CRITICAL')->count();
        $highCount = $findings->filter(fn ($v) => strtoupper((string) $v->cve?->severity) === 'HIGH')->count();

        $topFindings = $findings->take(8);
        $remaining = max(0, $findings->count() - $topFindings->count());
        $detailUrl = rtrim((string) config('app.url', 'http://localhost:8000'), '/')."/servers/{$server->id}";

        if ($channel->type === AlertChannel::TYPE_TELEGRAM) {
            $header = $kevCount > 0
                ? '🚨 <b>VPSPatrol — EXPLOITED (KEV) ALERT</b>'
                : '⚠️ <b>VPSPatrol — New Vulnerability Alert</b>';

            $lines = [
                $header,
                '',
                '🖥️ <b>Server:</b> <code>'.e($server->name).'</code> ('.e($server->hostname ?: 'unknown').')',
                '🐧 <b>OS:</b> <code>'.e(trim("{$server->os_distro} {$server->os_version}")).'</code>',
                "📊 <b>New Findings:</b> {$findings->count()} (KEV: <b>{$kevCount}</b> | Critical: <b>{$criticalCount}</b> | High: <b>{$highCount}</b>)",
                '',
                '<b>Top Findings:</b>',
            ];

            foreach ($topFindings as $v) {
                $cveId = $v->cve?->cve_id ?? 'UNKNOWN';
                $score = $v->cve?->cvss_score !== null ? number_format($v->cve->cvss_score, 1) : 'N/A';
                $kevTag = $v->is_kev ? ' 🔥KEV' : '';
                $fix = $v->fixed_version ? " → <code>{$v->fixed_version}</code>" : '';
                $lines[] = "• <code>".e($cveId)."</code> [{$score}{$kevTag}] — <code>".e($v->package_name)."</code>{$fix}";
            }

            if ($remaining > 0) {
                $lines[] = "<i>...dan {$remaining} temuan lainnya.</i>";
            }

            $lines[] = '';
            $lines[] = '🔗 <a href="'.e($detailUrl).'">Buka Detail &amp; Auto-Remediation</a>';

            $this->sendTelegram($channel, implode("\n", $lines));

            return;
        }

        if ($channel->type === AlertChannel::TYPE_DISCORD) {
            $color = $kevCount > 0 ? 0xDC2626 : ($criticalCount > 0 ? 0xE11D48 : 0xF97316);
            $topLines = $topFindings->map(function (ServerVulnerability $v): string {
                $cveId = $v->cve?->cve_id ?? 'UNKNOWN';
                $score = $v->cve?->cvss_score !== null ? number_format($v->cve->cvss_score, 1) : 'N/A';
                $kevTag = $v->is_kev ? ' 🔥 **KEV**' : '';
                $fix = $v->fixed_version ? " → `{$v->fixed_version}`" : '';

                return "• `{$cveId}` (**{$score}**{$kevTag}) — `{$v->package_name}`{$fix}";
            })->implode("\n");

            if ($remaining > 0) {
                $topLines .= "\n*...dan {$remaining} temuan lainnya.*";
            }

            $this->sendDiscord($channel, [
                'username' => 'VPSPatrol',
                'embeds' => [[
                    'title' => $kevCount > 0
                        ? "🚨 EXPLOITED (KEV) Detected on {$server->name}"
                        : "⚠️ New Vulnerabilities on {$server->name}",
                    'url' => $detailUrl,
                    'color' => $color,
                    'fields' => [
                        ['name' => 'Host / OS', 'value' => "`{$server->hostname}` • {$server->os_distro} {$server->os_version}", 'inline' => true],
                        ['name' => 'Summary', 'value' => "KEV: **{$kevCount}** | Critical: **{$criticalCount}** | High: **{$highCount}**", 'inline' => true],
                        ['name' => 'Top Findings', 'value' => $topLines ?: 'None', 'inline' => false],
                    ],
                    'footer' => ['text' => 'VPSPatrol • Multi-Server CVE & KEV Radar'],
                    'timestamp' => now()->toIso8601String(),
                ]],
            ]);

            return;
        }

        // Generic Webhook JSON
        $this->sendWebhook($channel, [
            'event' => 'vpspatrol.vulnerabilities.detected',
            'server' => [
                'id' => $server->id,
                'uuid' => $server->uuid,
                'name' => $server->name,
                'hostname' => $server->hostname,
                'os' => trim("{$server->os_distro} {$server->os_version}"),
                'detail_url' => $detailUrl,
            ],
            'summary' => [
                'total_new' => $findings->count(),
                'kev' => $kevCount,
                'critical' => $criticalCount,
                'high' => $highCount,
            ],
            'findings' => $topFindings->map(fn (ServerVulnerability $v): array => [
                'cve_id' => $v->cve?->cve_id,
                'severity' => $v->cve?->severity,
                'cvss_score' => $v->cve?->cvss_score,
                'is_kev' => $v->is_kev,
                'package_name' => $v->package_name,
                'installed_version' => $v->installed_version,
                'fixed_version' => $v->fixed_version,
            ])->values()->all(),
            'timestamp' => now()->toIso8601String(),
        ]);
    }

    protected function sendTelegram(AlertChannel $channel, string $htmlText): void
    {
        $cfg = $channel->config ?? [];
        $token = trim((string) ($cfg['bot_token'] ?? ''));
        $chatId = trim((string) ($cfg['chat_id'] ?? ''));

        if ($token === '' || $chatId === '') {
            throw new \RuntimeException('Telegram bot_token and chat_id are required.');
        }

        $payload = [
            'chat_id' => $chatId,
            'text' => $htmlText,
            'parse_mode' => 'HTML',
            'disable_web_page_preview' => true,
        ];

        if (! empty($cfg['thread_id'])) {
            $payload['message_thread_id'] = (int) $cfg['thread_id'];
        }

        $response = Http::timeout(15)
            ->acceptJson()
            ->post("https://api.telegram.org/bot{$token}/sendMessage", $payload);

        if ($response->failed()) {
            $desc = $response->json('description') ?: "HTTP {$response->status()}";
            throw new \RuntimeException("Telegram API error: {$desc}");
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    protected function sendDiscord(AlertChannel $channel, array $payload): void
    {
        $url = trim((string) (($channel->config ?? [])['webhook_url'] ?? ''));
        if ($url === '') {
            throw new \RuntimeException('Discord webhook_url is required.');
        }

        $response = Http::timeout(15)->acceptJson()->post($url, $payload);

        if ($response->failed()) {
            throw new \RuntimeException("Discord Webhook error: HTTP {$response->status()} {$response->body()}");
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    protected function sendWebhook(AlertChannel $channel, array $payload): void
    {
        $url = trim((string) (($channel->config ?? [])['webhook_url'] ?? ''));
        if ($url === '') {
            throw new \RuntimeException('Webhook URL is required.');
        }

        $response = Http::timeout(15)->acceptJson()->post($url, $payload);

        if ($response->failed()) {
            throw new \RuntimeException("Webhook error: HTTP {$response->status()}");
        }
    }
}
