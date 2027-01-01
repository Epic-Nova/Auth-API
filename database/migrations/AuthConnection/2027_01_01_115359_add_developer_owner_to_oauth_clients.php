<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::connection('AuthConnection')->table('OAuthClients', function (Blueprint $table) {
            $table->uuid('DeveloperOwnerId')->nullable()->index();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::connection('AuthConnection')->table('OAuthClients', function (Blueprint $table) {
            $table->dropColumn('DeveloperOwnerId');
        });
    }
};
