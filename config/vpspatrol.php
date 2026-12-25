<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Edition Feature Flag ('selfhost' | 'cloud')
    |--------------------------------------------------------------------------
    */
    'edition' => env('VPSPATROL_EDITION', 'selfhost'),

    /*
    |--------------------------------------------------------------------------
    | Vulnerability Intelligence Feeds & APIs
    |--------------------------------------------------------------------------
    */
    'osv' => [
        'base_url' => env('OSV_API_URL', 'https://api.osv.dev/v1'),
        'mirror_base_url' => env('OSV_MIRROR_BASE_URL', 'https://osv-vulnerabilities.storage.googleapis.com'),
        // Match mode: 'local_first' (offline when ecosystem synced, else API), 'local_only', or 'live_api'
        'match_mode' => env('OSV_MATCH_MODE', 'local_first'),
        'batch_size' => (int) env('OSV_BATCH_SIZE', 100),
        'pool_concurrency' => (int) env('OSV_POOL_CONCURRENCY', 5),
        'timeout' => (int) env('OSV_TIMEOUT', 20),
        'cache_ttl_hours' => (int) env('OSV_CACHE_TTL_HOURS', 6),
        'advisory_cache_ttl_hours' => (int) env('OSV_ADVISORY_CACHE_TTL_HOURS', 12),
        'rate_limit_per_minute' => (int) env('OSV_RATE_LIMIT_PER_MINUTE', 30),
    ],

    'cisa_kev' => [
        'feed_url' => env(
            'CISA_KEV_URL',
            'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
        ),
        'timeout' => (int) env('CISA_KEV_TIMEOUT', 30),
    ],

    'nvd' => [
        'base_url' => env('NVD_API_URL', 'https://services.nvd.nist.gov/rest/json/cves/2.0'),
        'api_key' => env('NVD_API_KEY'),
        'timeout' => (int) env('NVD_TIMEOUT', 20),
        'cache_ttl_hours' => (int) env('NVD_CACHE_TTL_HOURS', 24),
    ],

    'cve_org' => [
        'base_url' => env('CVEORG_API_URL', 'https://cveawg.mitre.org/api/cve'),
        'timeout' => (int) env('CVEORG_TIMEOUT', 15),
    ],

    'epss' => [
        'base_url' => env('EPSS_API_URL', 'https://api.first.org/data/v1/epss'),
        'timeout' => (int) env('EPSS_TIMEOUT', 20),
        'batch_size' => (int) env('EPSS_BATCH_SIZE', 100),
    ],

    /*
    |--------------------------------------------------------------------------
    | Server Online Threshold & Auto-Enrollment
    |--------------------------------------------------------------------------
    | Servers that haven't reported within this many minutes are considered offline.
    | Set VPSPATROL_ENROLLMENT_KEY to allow fleet auto-registration via /api/v1/enroll.
    */
    'server_offline_minutes' => (int) env('SERVER_OFFLINE_MINUTES', 420),
    'enrollment_key' => env('VPSPATROL_ENROLLMENT_KEY'),
];
