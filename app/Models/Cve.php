<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;

class Cve extends Model
{
    use HasFactory;

    public const SEVERITY_CRITICAL = 'CRITICAL';
    public const SEVERITY_HIGH = 'HIGH';
    public const SEVERITY_MEDIUM = 'MEDIUM';
    public const SEVERITY_LOW = 'LOW';
    public const SEVERITY_UNKNOWN = 'UNKNOWN';

    protected $fillable = [
        'cve_id',
        'osv_id',
        'aliases',
        'summary',
        'description',
        'severity',
        'cvss_score',
        'cvss_vector',
        'cvss_version',
        'epss_score',
        'epss_percentile',
        'epss_scored_at',
        'is_kev',
        'kev_added_date',
        'kev_due_date',
        'kev_ransomware_use',
        'references',
        'published_at',
        'modified_at',
        'nvd_enriched_at',
    ];

    protected function casts(): array
    {
        return [
            'aliases' => 'array',
            'references' => 'array',
            'cvss_score' => 'float',
            'epss_score' => 'float',
            'epss_percentile' => 'float',
            'epss_scored_at' => 'datetime',
            'is_kev' => 'boolean',
            'kev_added_date' => 'date',
            'kev_due_date' => 'date',
            'published_at' => 'datetime',
            'modified_at' => 'datetime',
            'nvd_enriched_at' => 'datetime',
        ];
    }

    public function serverVulnerabilities(): HasMany
    {
        return $this->hasMany(ServerVulnerability::class);
    }

    public function servers(): BelongsToMany
    {
        return $this->belongsToMany(Server::class, 'server_vulnerabilities')
            ->withPivot([
                'package_id',
                'package_name',
                'installed_version',
                'fixed_version',
                'status',
                'is_kev',
                'detected_at',
                'resolved_at',
            ])
            ->withTimestamps();
    }

    public function cisaKev(): HasOne
    {
        return $this->hasOne(CisaKev::class, 'cve_id', 'cve_id');
    }

    public function needsNvdEnrichment(): bool
    {
        if (! str_starts_with($this->cve_id, 'CVE-')) {
            return false;
        }

        if ($this->nvd_enriched_at === null) {
            return true;
        }

        $ttlHours = (int) config('vpspatrol.nvd.cache_ttl_hours', 24);

        return $this->nvd_enriched_at->lt(now()->subHours($ttlHours));
    }

    public static function severityFromCvss(?float $score): string
    {
        if ($score === null) {
            return self::SEVERITY_UNKNOWN;
        }

        return match (true) {
            $score >= 9.0 => self::SEVERITY_CRITICAL,
            $score >= 7.0 => self::SEVERITY_HIGH,
            $score >= 4.0 => self::SEVERITY_MEDIUM,
            $score > 0.0 => self::SEVERITY_LOW,
            default => self::SEVERITY_UNKNOWN,
        };
    }
}
