<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->create('AccountInvitations', function (Blueprint $table): void {
            $table->uuid('AccountIdentifier')->primary();
            $table->uuid('IssuedBy');
            $table->string('Network');
            $table->char('EmailKey', 64)->unique();
            $table->json('RequestedRoles');
            $table->text('Credential')->nullable();
            $table->unsignedTinyInteger('Remaining');
            $table->unsignedBigInteger('ExpiresAt');
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('AccountInvitations');
    }
};
