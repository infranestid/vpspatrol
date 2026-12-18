<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('servers', function (Blueprint $table) {
            $table->id();
            $table->uuid('uuid')->unique();
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->string('name');
            $table->string('hostname')->nullable()->index();
            $table->string('ip_address', 45)->nullable();
            $table->string('os_distro', 64)->nullable()->index();
            $table->string('os_version', 64)->nullable();
            $table->string('kernel_version', 128)->nullable();
            $table->string('architecture', 32)->nullable();
            $table->string('package_manager', 16)->nullable(); // dpkg, rpm, apk

            $table->string('status', 20)->default('pending')->index(); // pending, online, offline
            $table->string('scan_status', 20)->default('idle')->index(); // idle, queued, scanning, completed, failed
            $table->text('last_scan_error')->nullable();

            $table->timestamp('last_seen_at')->nullable()->index();
            $table->timestamp('last_scanned_at')->nullable();

            // Denormalized vulnerability & inventory counters for instant dashboard KPIs
            $table->unsignedInteger('packages_count')->default(0);
            $table->unsignedInteger('critical_count')->default(0);
            $table->unsignedInteger('high_count')->default(0);
            $table->unsignedInteger('medium_count')->default(0);
            $table->unsignedInteger('low_count')->default(0);
            $table->unsignedInteger('kev_count')->default(0);

            $table->json('metadata')->nullable();
            $table->timestamps();
            $table->softDeletes();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('servers');
    }
};
