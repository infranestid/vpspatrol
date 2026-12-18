<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class OsvMirrorSync extends Model
{
    protected $fillable = [
        'ecosystem',
        'etag',
        'advisories_count',
        'affected_rows_count',
        'status',
        'last_error',
        'synced_at',
    ];

    protected function casts(): array
    {
        return [
            'advisories_count' => 'integer',
            'affected_rows_count' => 'integer',
            'synced_at' => 'datetime',
        ];
    }
}
