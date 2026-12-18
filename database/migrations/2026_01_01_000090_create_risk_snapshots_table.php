<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('risk_snapshots', function (Blueprint $table) {
            $table->id();
            $table->date('recorded_on')->unique();
            $table->decimal('overall_score', 5, 1)->default(0);
            $table->decimal('exposure_score', 5, 1)->default(0);
            $table->decimal('exploitability_score', 5, 1)->default(0);
            $table->decimal('hygiene_score', 5, 1)->default(0);
            $table->unsignedInteger('total_servers')->default(0);
            $table->unsignedInteger('vulnerable_servers')->default(0);
            $table->unsignedInteger('open_cves')->default(0);
            $table->unsignedInteger('kev_findings')->default(0);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('risk_snapshots');
    }
};
