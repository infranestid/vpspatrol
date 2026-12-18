<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->boolean('reboot_required')->default(false)->index()->after('kev_count');
            $table->boolean('firewall_active')->nullable()->after('reboot_required');
            $table->string('ssh_root_login', 32)->nullable()->after('firewall_active');
            $table->json('security_hygiene')->nullable()->after('ssh_root_login');
        });
    }

    public function down(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->dropColumn([
                'reboot_required',
                'firewall_active',
                'ssh_root_login',
                'security_hygiene',
            ]);
        });
    }
};
