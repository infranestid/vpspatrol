<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('packages', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained()->cascadeOnDelete();
            $table->string('name', 255);
            $table->string('version', 128);
            $table->string('ecosystem', 64)->nullable(); // e.g., Ubuntu:22.04:LTS, Debian:12, Alpine:v3.19
            $table->string('architecture', 32)->nullable();
            $table->string('source_package', 255)->nullable();
            $table->timestamps();

            $table->index(['server_id', 'name']);
            $table->index(['ecosystem', 'name']);
            $table->unique(['server_id', 'name', 'version', 'architecture'], 'server_package_snapshot_unique');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('packages');
    }
};
