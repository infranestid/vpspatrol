<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

class AlertChannel extends Model
{
    public const TYPE_TELEGRAM = 'telegram';
    public const TYPE_DISCORD = 'discord';
    public const TYPE_WEBHOOK = 'webhook';

    public const SEVERITY_KEV_ONLY = 'kev_only';
    public const SEVERITY_CRITICAL = 'critical';
    public const SEVERITY_HIGH = 'high';

    protected $fillable = [
        'name',
        'type',
        'config',
        'min_severity',
        'notify_on_kev',
        'environment_filter',
        'tag_filter',
        'is_active',
        'last_sent_at',
        'last_error',
    ];

    protected function casts(): array
    {
        return [
            'config' => 'encrypted:array',
            'notify_on_kev' => 'boolean',
            'is_active' => 'boolean',
            'last_sent_at' => 'datetime',
        ];
    }

    public function scopeActive(Builder $query): Builder
    {
        return $query->where('is_active', true);
    }

    /**
     * Determine whether this alert channel matches a server's environment and tag scope.
     */
    public function matchesServerScope(Server $server): bool
    {
        if (! empty($this->environment_filter)) {
            if (strtolower((string) $server->environment) !== strtolower($this->environment_filter)) {
                return false;
            }
        }

        if (! empty($this->tag_filter)) {
            if (! $server->hasTag($this->tag_filter)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Return a safe, masked destination summary for display in the UI.
     */
    public function maskedTarget(): string
    {
        $cfg = $this->config ?? [];

        if ($this->type === self::TYPE_TELEGRAM) {
            $chatId = (string) ($cfg['chat_id'] ?? '');
            $thread = ! empty($cfg['thread_id']) ? " (topic #{$cfg['thread_id']})" : '';
            $kind = str_starts_with($chatId, '-') ? 'Group' : 'Chat';

            return "{$kind} ID: {$chatId}{$thread}";
        }

        $url = (string) ($cfg['webhook_url'] ?? '');
        if ($url === '') {
            return 'Not configured';
        }

        $parsed = parse_url($url);
        $host = $parsed['host'] ?? 'webhook';
        $tail = substr($url, -6);

        return "https://{$host}/...{$tail}";
    }
}
