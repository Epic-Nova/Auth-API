<?php

use Database\Seeders\DatabaseSeeder;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
        $seeder = app(DatabaseSeeder::class)->setContainer(app());
        $seeder();
    }

    public function down(): void
    {
        // Definitions can be in use or customized, so keep them on rollback.
    }
};
