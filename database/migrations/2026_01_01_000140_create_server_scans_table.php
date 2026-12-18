<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('server_scans', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained()->cascadeOnDelete();
            $table->string('status', 20)->default('completed')->index(); // completed, failed
            $table->string('match_mode', 32)->nullable(); // local_mirror, live_api, skipped
            $table->unsignedInteger('packages_count')->default(0);
            $table->unsignedInteger('total_active_vulns')->default(0);
            $table->unsignedInteger('new_cves_count')->default(0);
            $table->unsignedInteger('resolved_cves_count')->default(0);
            $table->unsignedInteger('kev_count')->default(0);
            $table->unsignedInteger('critical_count')->default(0);
            $table->unsignedInteger('high_count')->default(0);
            $table->unsignedInteger('medium_count')->default(0);
            $table->unsignedInteger('low_count')->default(0);
            $table->unsignedInteger('duration_ms')->nullable();
            $table->text('error_message')->nullable();
            $table->timestamp('started_at')->nullable();
            $table->timestamp('completed_at')->nullable();
            $table->timestamps();

            $table->index(['server_id', 'created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('server_scans');
    }
};
