<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('osv_affected_packages', function (Blueprint $table) {
            $table->string('ecosystem', 255)->change();
        });

        Schema::table('osv_advisories', function (Blueprint $table) {
            $table->string('ecosystem_group', 128)->change();
        });

        Schema::table('osv_mirror_syncs', function (Blueprint $table) {
            $table->string('ecosystem', 128)->change();
        });
    }

    public function down(): void
    {
        Schema::table('osv_affected_packages', function (Blueprint $table) {
            $table->string('ecosystem', 64)->change();
        });

        Schema::table('osv_advisories', function (Blueprint $table) {
            $table->string('ecosystem_group', 64)->change();
        });

        Schema::table('osv_mirror_syncs', function (Blueprint $table) {
            $table->string('ecosystem', 64)->change();
        });
    }
};
