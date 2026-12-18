<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('osv_mirror_syncs', function (Blueprint $table) {
            $table->id();
            $table->string('ecosystem', 64)->unique();
            $table->string('etag', 128)->nullable();
            $table->unsignedInteger('advisories_count')->default(0);
            $table->unsignedInteger('affected_rows_count')->default(0);
            $table->string('status', 24)->default('pending'); // pending, syncing, ready, failed
            $table->text('last_error')->nullable();
            $table->timestamp('synced_at')->nullable();
            $table->timestamps();
        });

        Schema::create('osv_advisories', function (Blueprint $table) {
            $table->id();
            $table->string('osv_id', 64)->unique();
            $table->string('cve_id', 64)->index();
            $table->string('ecosystem_group', 64)->index();
            $table->text('summary')->nullable();
            $table->text('description')->nullable();
            $table->string('severity', 16)->default('UNKNOWN')->index();
            $table->decimal('cvss_score', 4, 1)->nullable();
            $table->string('cvss_vector', 128)->nullable();
            $table->string('cvss_version', 16)->nullable();
            $table->json('aliases')->nullable();
            $table->json('references')->nullable();
            $table->timestamp('published_at')->nullable();
            $table->timestamp('modified_at')->nullable();
            $table->timestamps();
        });

        Schema::create('osv_affected_packages', function (Blueprint $table) {
            $table->id();
            $table->foreignId('osv_advisory_id')->constrained('osv_advisories')->cascadeOnDelete();
            $table->string('ecosystem', 64);
            $table->string('package_name', 255);
            $table->string('introduced_version', 128)->nullable();
            $table->string('fixed_version', 128)->nullable();
            $table->json('affected_versions')->nullable();
            $table->timestamps();

            $table->index(['ecosystem', 'package_name'], 'osv_aff_eco_pkg_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('osv_affected_packages');
        Schema::dropIfExists('osv_advisories');
        Schema::dropIfExists('osv_mirror_syncs');
    }
};
