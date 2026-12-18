<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('server_vulnerabilities', function (Blueprint $table) {
            $table->text('triage_note')->nullable()->after('status');
            $table->timestamp('triage_expires_at')->nullable()->index()->after('triage_note');
            $table->foreignId('triaged_by')->nullable()->after('triage_expires_at')->constrained('users')->nullOnDelete();
            $table->timestamp('triaged_at')->nullable()->after('triaged_by');
        });
    }

    public function down(): void
    {
        Schema::table('server_vulnerabilities', function (Blueprint $table) {
            $table->dropConstrainedForeignId('triaged_by');
            $table->dropColumn(['triage_note', 'triage_expires_at', 'triaged_at']);
        });
    }
};
