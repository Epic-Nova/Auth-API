<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'RestrictionsConnection';

    public function up(): void
    {
        Schema::connection($this->connection)->table('Shards', function (Blueprint $table): void {
            $table->enum('InfrastructureVpnAccess', ['public', 'private', 'both'])->nullable();
            $table->boolean('bInfrastructureRabbitPublicInbox')->nullable();
            $table->boolean('bInfrastructureRabbitPrivateQueue')->nullable();
        });
    }

    public function down(): void
    {
        Schema::connection($this->connection)->table('Shards', function (Blueprint $table): void {
            $table->dropColumn(['InfrastructureVpnAccess', 'bInfrastructureRabbitPublicInbox', 'bInfrastructureRabbitPrivateQueue']);
        });
    }
};
