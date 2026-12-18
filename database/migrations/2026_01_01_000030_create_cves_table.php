<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('cves', function (Blueprint $table) {
            $table->id();
            $table->string('cve_id', 64)->unique(); // Primary CVE-YYYY-NNNNN or OSV ID fallback
            $table->string('osv_id', 64)->nullable()->index();
            $table->json('aliases')->nullable();
            $table->text('summary')->nullable();
            $table->text('description')->nullable();

            $table->string('severity', 16)->default('UNKNOWN')->index(); // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
            $table->decimal('cvss_score', 4, 1)->nullable()->index();
            $table->string('cvss_vector', 128)->nullable();
            $table->string('cvss_version', 16)->nullable();

            $table->boolean('is_kev')->default(false)->index();
            $table->date('kev_added_date')->nullable();
            $table->date('kev_due_date')->nullable();
            $table->string('kev_ransomware_use', 64)->nullable();

            $table->json('references')->nullable();
            $table->timestamp('published_at')->nullable();
            $table->timestamp('modified_at')->nullable();
            $table->timestamp('nvd_enriched_at')->nullable()->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('cves');
    }
};
