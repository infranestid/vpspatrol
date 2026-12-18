<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('alert_channels', function (Blueprint $table) {
            $table->id();
            $table->string('name', 120);
            $table->string('type', 24)->index(); // telegram, discord, webhook
            $table->text('config'); // encrypted JSON payload (bot_token/chat_id or webhook_url)
            $table->string('min_severity', 20)->default('critical'); // kev_only, critical, high
            $table->boolean('notify_on_kev')->default(true);
            $table->boolean('is_active')->default(true)->index();
            $table->timestamp('last_sent_at')->nullable();
            $table->text('last_error')->nullable();
            $table->timestamps();
        });

        Schema::table('server_vulnerabilities', function (Blueprint $table) {
            $table->timestamp('alerted_at')->nullable()->after('detected_at')->index();
        });
    }

    public function down(): void
    {
        Schema::table('server_vulnerabilities', function (Blueprint $table) {
            $table->dropColumn('alerted_at');
        });

        Schema::dropIfExists('alert_channels');
    }
};
