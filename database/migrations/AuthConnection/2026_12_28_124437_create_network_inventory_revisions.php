<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection('AuthConnection')->create('NetworkInventoryRevisions', function (Blueprint $table): void {
            $table->unsignedBigInteger('Revision')->primary();
            $table->uuid('ActorIdentifier')->index();
            $table->timestamp('CreatedAt');
            $table->json('Inventory');
        });
    }

    public function down(): void
    {
        Schema::connection('AuthConnection')->dropIfExists('NetworkInventoryRevisions');
    }
};
