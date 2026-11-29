<?php

use Database\Seeders\AttachableDataSeeder;
use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        app(AttachableDataSeeder::class)->run();
    }

    public function down(): void
    {
        // Deleting a definition would also delete any attached billing address values.
    }
};
