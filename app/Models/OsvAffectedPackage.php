<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class OsvAffectedPackage extends Model
{
    protected $fillable = [
        'osv_advisory_id',
        'ecosystem',
        'package_name',
        'introduced_version',
        'fixed_version',
        'affected_versions',
    ];

    protected function casts(): array
    {
        return [
            'affected_versions' => 'array',
        ];
    }

    public function advisory(): BelongsTo
    {
        return $this->belongsTo(OsvAdvisory::class, 'osv_advisory_id');
    }
}
