<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Server Side Rendering
    |--------------------------------------------------------------------------
    */
    'ssr' => [
        'enabled' => false,
        'url' => 'http://127.0.0.1:13714',
        'ensure_bundle_exists' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Pages & Testing
    |--------------------------------------------------------------------------
    | Explicit case-sensitive path to `resources/js/Pages` for Linux CI & prod.
    */
    'pages' => [
        'ensure_pages_exist' => false,
        'paths' => [
            resource_path('js/Pages'),
        ],
        'extensions' => [
            'js',
            'jsx',
            'ts',
            'tsx',
        ],
    ],

    'testing' => [
        'ensure_pages_exist' => true,
        'page_paths' => [
            resource_path('js/Pages'),
        ],
        'page_extensions' => [
            'js',
            'jsx',
            'ts',
            'tsx',
        ],
    ],
];
