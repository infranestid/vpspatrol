<?php

namespace App\Models;

use App\Services\FleetCacheService;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Support\Str;
use Laravel\Sanctum\HasApiTokens;

class Server extends Model
{
    use HasApiTokens, HasFactory, SoftDeletes;

    public const ENVIRONMENTS = ['production', 'staging', 'development', 'testing'];

    protected $fillable = [
        'uuid',
        'user_id',
        'name',
        'environment',
        'tags',
        'hostname',
        'ip_address',
        'os_distro',
        'os_version',
        'kernel_version',
        'architecture',
        'package_manager',
        'status',
        'scan_status',
        'last_scan_error',
        'last_seen_at',
        'last_scanned_at',
        'packages_count',
        'packages_hash',
        'critical_count',
        'high_count',
        'medium_count',
        'low_count',
        'kev_count',
        'reboot_required',
        'firewall_active',
        'ssh_root_login',
        'security_hygiene',
        'metadata',
    ];

    protected function casts(): array
    {
        return [
            'last_seen_at' => 'datetime',
            'last_scanned_at' => 'datetime',
            'packages_count' => 'integer',
            'critical_count' => 'integer',
            'high_count' => 'integer',
            'medium_count' => 'integer',
            'low_count' => 'integer',
            'kev_count' => 'integer',
            'reboot_required' => 'boolean',
            'firewall_active' => 'boolean',
            'security_hygiene' => 'array',
            'tags' => 'array',
            'metadata' => 'array',
        ];
    }

    protected static function booted(): void
    {
        static::creating(function (Server $server): void {
            if (empty($server->uuid)) {
                $server->uuid = (string) Str::uuid();
            }
        });

        static::saved(fn () => FleetCacheService::flush());
        static::deleted(fn () => FleetCacheService::flush());
    }

    /*
    |--------------------------------------------------------------------------
    | Relationships
    |--------------------------------------------------------------------------
    */

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function packages(): HasMany
    {
        return $this->hasMany(Package::class);
    }

    public function vulnerabilities(): HasMany
    {
        return $this->hasMany(ServerVulnerability::class);
    }

    public function openVulnerabilities(): HasMany
    {
        return $this->hasMany(ServerVulnerability::class)->activeRisk();
    }

    public function scans(): HasMany
    {
        return $this->hasMany(ServerScan::class);
    }

    public function cves(): BelongsToMany
    {
        return $this->belongsToMany(Cve::class, 'server_vulnerabilities')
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

    /*
    |--------------------------------------------------------------------------
    | Scopes
    |--------------------------------------------------------------------------
    */

    public function scopeVulnerable(Builder $query): Builder
    {
        return $query->where(function (Builder $q): void {
            $q->where('critical_count', '>', 0)
                ->orWhere('high_count', '>', 0)
                ->orWhere('medium_count', '>', 0)
                ->orWhere('low_count', '>', 0);
        });
    }

    public function scopeClean(Builder $query): Builder
    {
        return $query
            ->where('critical_count', 0)
            ->where('high_count', 0)
            ->where('medium_count', 0)
            ->where('low_count', 0);
    }

    public function scopeEnvironment(Builder $query, string $environment): Builder
    {
        return $query->where('environment', strtolower(trim($environment)));
    }

    /**
     * Normalize comma-separated string or array of tags into clean lowercase slugs.
     *
     * @param  string|array<int, mixed>|null  $input
     * @return array<int, string>
     */
    public static function normalizeTags(string|array|null $input): array
    {
        if ($input === null || $input === '') {
            return [];
        }

        $items = is_string($input) ? explode(',', $input) : $input;

        return collect($items)
            ->map(fn ($tag) => strtolower(trim((string) $tag)))
            ->map(fn (string $tag) => preg_replace('/[^a-z0-9._-]/', '-', $tag) ?? '')
            ->map(fn (string $tag) => trim($tag, '-'))
            ->filter(fn (string $tag) => $tag !== '' && strlen($tag) <= 40)
            ->unique()
            ->take(15)
            ->values()
            ->all();
    }

    /**
     * Check if this server carries a specific tag (case-insensitive).
     */
    public function hasTag(string $tag): bool
    {
        $needle = strtolower(trim($tag));
        if ($needle === '') {
            return false;
        }

        return in_array($needle, array_map('strtolower', $this->tags ?? []), true);
    }

    /*
    |--------------------------------------------------------------------------
    | Helpers
    |--------------------------------------------------------------------------
    */

    public function isOnline(): bool
    {
        if (! $this->last_seen_at) {
            return false;
        }

        $thresholdMinutes = (int) config('vpspatrol.server_offline_minutes', 420);

        return $this->last_seen_at->greaterThanOrEqualTo(now()->subMinutes($thresholdMinutes));
    }

    public function isVulnerable(): bool
    {
        return ($this->critical_count + $this->high_count + $this->medium_count + $this->low_count) > 0;
    }

    public function totalOpenVulnerabilities(): int
    {
        return $this->critical_count + $this->high_count + $this->medium_count + $this->low_count;
    }

    /**
     * Compatibility helper for Laravel's ThrottleRequests middleware when a Server Sanctum token is authenticated.
     */
    public function getAuthIdentifier(): mixed
    {
        return $this->getKey();
    }

    /**
     * Map server OS distro & version to OSV.dev ecosystem identifier.
     * Supports all OSV Linux ecosystems: Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux,
     * Red Hat, SUSE, openSUSE, Azure Linux, Mageia, Wolfi, and Chainguard.
     */
    public function resolveOsvEcosystem(): ?string
    {
        $distro = strtolower(trim((string) $this->os_distro));
        $version = trim((string) $this->os_version);

        if ($distro === '') {
            return null;
        }

        return match (true) {
            str_contains($distro, 'debian') => $version !== '' ? 'Debian:'.explode('.', $version)[0] : 'Debian',
            str_contains($distro, 'ubuntu') => $this->resolveUbuntuEcosystem($version),
            str_contains($distro, 'alpine') => $this->resolveAlpineEcosystem($version),
            str_contains($distro, 'rocky') => $version !== '' ? 'Rocky Linux:'.explode('.', $version)[0] : 'Rocky Linux',
            str_contains($distro, 'alma') => $version !== '' ? 'AlmaLinux:'.explode('.', $version)[0] : 'AlmaLinux',
            str_contains($distro, 'rhel'), str_contains($distro, 'redhat') => $version !== '' ? 'Red Hat:enterprise_linux:'.explode('.', $version)[0].'::appstream' : 'Red Hat',
            str_contains($distro, 'opensuse') => 'openSUSE',
            str_contains($distro, 'sles'), str_contains($distro, 'sled'), str_contains($distro, 'suse') => 'SUSE',
            str_contains($distro, 'azurelinux'), str_contains($distro, 'mariner') => 'Azure Linux',
            str_contains($distro, 'mageia') => $version !== '' ? 'Mageia:'.explode('.', $version)[0] : 'Mageia',
            str_contains($distro, 'wolfi') => 'Wolfi',
            str_contains($distro, 'chainguard') => 'Chainguard',
            default => null,
        };
    }

    private function resolveUbuntuEcosystem(string $version): string
    {
        if ($version === '') {
            return 'Ubuntu';
        }

        // Extract major.minor (e.g. 22.04 from 22.04.4)
        $parts = explode('.', $version);
        $majorMinor = count($parts) >= 2 ? "{$parts[0]}.{$parts[1]}" : $version;

        $ltsVersions = ['16.04', '18.04', '20.04', '22.04', '24.04', '26.04'];

        return in_array($majorMinor, $ltsVersions, true)
            ? "Ubuntu:{$majorMinor}:LTS"
            : "Ubuntu:{$majorMinor}";
    }

    private function resolveAlpineEcosystem(string $version): string
    {
        if ($version === '') {
            return 'Alpine';
        }

        $clean = ltrim($version, 'vV');
        $parts = explode('.', $clean);
        $majorMinor = count($parts) >= 2 ? "{$parts[0]}.{$parts[1]}" : $clean;

        return "Alpine:v{$majorMinor}";
    }

    /**
     * Recalculate denormalized severity & KEV counters from open vulnerabilities.
     */
    public function recalculateVulnerabilityCounters(): void
    {
        $counts = $this->openVulnerabilities()
            ->join('cves', 'cves.id', '=', 'server_vulnerabilities.cve_id')
            ->selectRaw("
                SUM(CASE WHEN cves.severity = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count,
                SUM(CASE WHEN cves.severity = 'HIGH' THEN 1 ELSE 0 END) as high_count,
                SUM(CASE WHEN cves.severity = 'MEDIUM' THEN 1 ELSE 0 END) as medium_count,
                SUM(CASE WHEN cves.severity = 'LOW' THEN 1 ELSE 0 END) as low_count,
                SUM(CASE WHEN server_vulnerabilities.is_kev = true THEN 1 ELSE 0 END) as kev_count
            ")
            ->first();

        $this->update([
            'critical_count' => (int) ($counts->critical_count ?? 0),
            'high_count' => (int) ($counts->high_count ?? 0),
            'medium_count' => (int) ($counts->medium_count ?? 0),
            'low_count' => (int) ($counts->low_count ?? 0),
            'kev_count' => (int) ($counts->kev_count ?? 0),
        ]);

        FleetCacheService::flush();
    }
}
