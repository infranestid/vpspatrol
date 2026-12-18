<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Facades\Log;
use Throwable;

class AuditLog extends Model
{
    public $timestamps = false;

    protected $fillable = [
        'user_id',
        'actor_name',
        'actor_email',
        'action',
        'target_type',
        'target_label',
        'details',
        'ip_address',
        'created_at',
    ];

    protected function casts(): array
    {
        return [
            'details' => 'array',
            'created_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    /**
     * Record a security/governance audit event safely (never throws if logging fails).
     *
     * @param  array<string, mixed>  $details
     */
    public static function record(
        string $action,
        ?string $targetType = null,
        ?string $targetLabel = null,
        array $details = [],
        ?User $actor = null
    ): ?self {
        try {
            $req = app()->bound('request') ? request() : null;
            $resolvedActor = $actor ?? ($req?->user() instanceof User ? $req->user() : null);

            return self::create([
                'user_id' => $resolvedActor?->id,
                'actor_name' => $resolvedActor?->name ?? 'System',
                'actor_email' => $resolvedActor?->email,
                'action' => $action,
                'target_type' => $targetType,
                'target_label' => $targetLabel,
                'details' => ! empty($details) ? $details : null,
                'ip_address' => $req?->ip(),
                'created_at' => now(),
            ]);
        } catch (Throwable $e) {
            Log::warning('Failed to write audit log entry', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);

            return null;
        }
    }
}
