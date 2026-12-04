<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->connection)->create('PublishedAuthContracts', function (Blueprint $table): void {
            $table->uuid('ApplicationIdentifier');
            $table->uuid('Generation');
            $table->string('Operation', 180);
            $table->char('RouteHash', 64);
            $table->text('Contract');
            $table->primary(['ApplicationIdentifier', 'Operation'], 'PublishedAuthContracts_Operation_PK');
            $table->unique(['ApplicationIdentifier', 'RouteHash'], 'PublishedAuthContracts_Route_UI');
        });
    }

    public function down(): void
    {
        Schema::connection($this->connection)->dropIfExists('PublishedAuthContracts');
    }
};
