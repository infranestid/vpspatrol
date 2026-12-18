<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ServerScan extends Model
{
    public const STATUS_COMPLETED = 'completed';
    public const STATUS_FAILED = 'failed';

    protected $fillable = [
        'server_id',
        'status',
        'match_mode',
        'packages_count',
        'total_active_vulns',
        'new_cves_count',
        'resolved_cves_count',
        'kev_count',
        'critical_count',
        'high_count',
        'medium_count',
        'low_count',
        'duration_ms',
        'error_message',
        'started_at',
        'completed_at',
    ];

    protected function casts(): array
    {
        return [
            'packages_count' => 'integer',
            'total_active_vulns' => 'integer',
            'new_cves_count' => 'integer',
            'resolved_cves_count' => 'integer',
            'kev_count' => 'integer',
            'critical_count' => 'integer',
            'high_count' => 'integer',
            'medium_count' => 'integer',
            'low_count' => 'integer',
            'duration_ms' => 'integer',
            'started_at' => 'datetime',
            'completed_at' => 'datetime',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
