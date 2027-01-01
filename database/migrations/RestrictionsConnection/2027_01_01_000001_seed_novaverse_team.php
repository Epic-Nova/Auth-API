<?php

use Database\Seeders\NovaVerseTeamSeeder;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        app(NovaVerseTeamSeeder::class)->run();
    }

    public function down(): void
    {
        // Keep customized authorization records on rollback, as with the base catalog.
    }
};
