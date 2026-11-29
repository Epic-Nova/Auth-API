<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->create('HostedProviderLaunchPermits', function (Blueprint $table): void {
            $table->string('InstanceIdentifier', 128)->primary();
            $table->foreignUlid('RegistrationIdentifier')
                ->index('HostedProviderLaunchPermits_RegistrationIndex')
                ->constrained('HostedProviderRegistrations', 'RegistrationIdentifier', 'HostedProviderLaunchPermits_Registration_FK')
                ->cascadeOnDelete();
            $table->string('PackageVersion', 32);
            $table->char('PackageDigest', 64);
            $table->timestamp('ExpiresAt');
            $table->string('ConsumedTokenIdentifier', 128)->nullable();
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('HostedProviderLaunchPermits');
    }
};
