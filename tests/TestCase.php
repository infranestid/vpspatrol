<?php

namespace Tests;

use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use RuntimeException;

abstract class TestCase extends BaseTestCase
{
    /**
     * Safety guard: refuse to execute RefreshDatabase or any test traits if
     * Laravel is pointing at a non-SQLite in-memory database (e.g. when
     * `bootstrap/cache/config.php` is cached with PostgreSQL).
     *
     * @return array<string, string>
     */
    protected function setUpTraits(): array
    {
        $connection = (string) config('database.default');
        $sqliteDb = (string) config('database.connections.sqlite.database');

        if ($connection !== 'sqlite' || $sqliteDb !== ':memory:') {
            throw new RuntimeException(
                "SAFETY GUARD: Refusing to run PHPUnit tests against database [{$connection}] (sqlite={$sqliteDb}). "
                .'Run `php artisan config:clear` first so phpunit.xml sqlite :memory: is used.'
            );
        }

        return parent::setUpTraits();
    }
}
