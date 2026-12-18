<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class OsvAdvisory extends Model
{
    protected $fillable = [
        'osv_id',
        'cve_id',
        'ecosystem_group',
        'summary',
        'description',
        'severity',
        'cvss_score',
        'cvss_vector',
        'cvss_version',
        'aliases',
        'references',
        'published_at',
        'modified_at',
    ];

    protected function casts(): array
    {
        return [
            'cvss_score' => 'float',
            'aliases' => 'array',
            'references' => 'array',
            'published_at' => 'datetime',
            'modified_at' => 'datetime',
        ];
    }

    public function affectedPackages(): HasMany
    {
        return $this->hasMany(OsvAffectedPackage::class);
    }
}
