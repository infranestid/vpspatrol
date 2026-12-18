<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('cisa_kevs', function (Blueprint $table) {
            $table->id();
            $table->string('cve_id', 32)->unique();
            $table->string('vendor_project')->nullable();
            $table->string('product')->nullable();
            $table->string('vulnerability_name')->nullable();
            $table->text('short_description')->nullable();
            $table->text('required_action')->nullable();
            $table->string('known_ransomware_campaign_use', 64)->nullable();
            $table->date('date_added')->nullable();
            $table->date('due_date')->nullable();
            $table->text('notes')->nullable();
            $table->json('cwes')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('cisa_kevs');
    }
};
