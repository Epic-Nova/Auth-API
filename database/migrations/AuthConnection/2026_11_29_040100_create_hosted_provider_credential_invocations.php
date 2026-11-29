<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection('AuthConnection')->create('HostedProviderCredentialInvocations', function (Blueprint $table): void {
            $table->char('InvocationDigest', 64)->primary();
            $table->foreignUlid('RegistrationIdentifier');
            $table->string('TokenIdentifier', 128);
            $table->string('ProviderIdentifier', 128);
            $table->string('Purpose', 32);
            $table->uuid('AccountIdentifier');
            $table->ulid('EnrollmentIdentifier');
            $table->char('ExpectedRevision', 32)->nullable();
            $table->text('EncryptedReplacement')->nullable();
            $table->timestamp('ExpiresAt')->index();

            $table->foreign('RegistrationIdentifier', 'HostedProviderInvocationRegistrationFk')
                ->references('RegistrationIdentifier')->on('HostedProviderRegistrations')->cascadeOnDelete();
            $table->foreign('TokenIdentifier', 'HostedProviderInvocationLeaseFk')
                ->references('TokenIdentifier')->on('HostedProviderWorkloadLeases')->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::connection('AuthConnection')->dropIfExists('HostedProviderCredentialInvocations');
    }
};
