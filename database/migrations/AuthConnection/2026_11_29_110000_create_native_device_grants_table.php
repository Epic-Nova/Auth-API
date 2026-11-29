<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->connection)->create('NativeDeviceGrants', function (Blueprint $table): void {
            $table->string('DeviceCodeHash', 64)->primary();
            $table->string('UserCodeHash', 64)->unique();
            $table->string('CodeChallenge', 43);
            $table->enum('State', ['Pending', 'Approved', 'Denied', 'Consumed'])->default('Pending');
            $table->string('PortalTokenIdentifier', 255)->nullable();
            $table->unsignedTinyInteger('PollInterval');
            $table->timestamp('NextPollAt');
            $table->timestamp('ExpiresAt')->index();
        });
    }

    public function down(): void
    {
        Schema::connection($this->connection)->dropIfExists('NativeDeviceGrants');
    }
};
