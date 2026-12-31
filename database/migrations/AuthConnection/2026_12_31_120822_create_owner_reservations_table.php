<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->create('OwnerReservations', function (Blueprint $table): void {
            // One first owner per Auth database. Keep the consumed row even if the owner closes the account.
            $table->unsignedTinyInteger('Singleton')->primary();
            $table->string('Network');
            $table->uuid('AccountIdentifier');
            $table->char('EmailKey', 64);
            $table->char('CodeMac', 64)->nullable();
            $table->unsignedTinyInteger('Failures');
            $table->unsignedBigInteger('ExpiresAt');
            $table->unsignedBigInteger('ClaimedAt')->nullable();
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('OwnerReservations');
    }
};
