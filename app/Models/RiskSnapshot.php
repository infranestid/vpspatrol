<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class RiskSnapshot extends Model
{
    protected $fillable = [
        'recorded_on',
        'overall_score',
        'exposure_score',
        'exploitability_score',
        'hygiene_score',
        'total_servers',
        'vulnerable_servers',
        'open_cves',
        'kev_findings',
    ];

    protected function casts(): array
    {
        return [
            'recorded_on' => 'date',
            'overall_score' => 'float',
            'exposure_score' => 'float',
            'exploitability_score' => 'float',
            'hygiene_score' => 'float',
            'total_servers' => 'integer',
            'vulnerable_servers' => 'integer',
            'open_cves' => 'integer',
            'kev_findings' => 'integer',
        ];
    }
}
