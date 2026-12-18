<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('cves', function (Blueprint $table) {
            $table->decimal('epss_score', 6, 5)->nullable()->index()->after('cvss_version');
            $table->decimal('epss_percentile', 6, 5)->nullable()->after('epss_score');
            $table->timestamp('epss_scored_at')->nullable()->after('epss_percentile');
        });
    }

    public function down(): void
    {
        Schema::table('cves', function (Blueprint $table) {
            $table->dropColumn(['epss_score', 'epss_percentile', 'epss_scored_at']);
        });
    }
};
