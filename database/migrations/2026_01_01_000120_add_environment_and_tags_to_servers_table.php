<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->string('environment', 32)->default('production')->index()->after('name');
            $table->json('tags')->nullable()->after('environment');
        });

        Schema::table('alert_channels', function (Blueprint $table) {
            $table->string('environment_filter', 32)->nullable()->after('notify_on_kev');
            $table->string('tag_filter', 64)->nullable()->after('environment_filter');
        });
    }

    public function down(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->dropColumn(['environment', 'tags']);
        });

        Schema::table('alert_channels', function (Blueprint $table) {
            $table->dropColumn(['environment_filter', 'tag_filter']);
        });
    }
};
