<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('server_vulnerabilities', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained()->cascadeOnDelete();
            $table->foreignId('package_id')->nullable()->constrained()->nullOnDelete();
            $table->foreignId('cve_id')->constrained('cves')->cascadeOnDelete();

            // Snapshot of affected package details at detection time
            $table->string('package_name', 255);
            $table->string('installed_version', 128);
            $table->string('fixed_version', 128)->nullable();

            $table->string('status', 20)->default('open')->index(); // open, fixed, ignored, false_positive
            $table->boolean('is_kev')->default(false)->index();
            $table->timestamp('detected_at')->useCurrent();
            $table->timestamp('resolved_at')->nullable();
            $table->json('raw_osv_match')->nullable();
            $table->timestamps();

            $table->index(['server_id', 'status']);
            $table->unique(
                ['server_id', 'cve_id', 'package_name', 'installed_version'],
                'server_vuln_unique'
            );
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('server_vulnerabilities');
    }
};
