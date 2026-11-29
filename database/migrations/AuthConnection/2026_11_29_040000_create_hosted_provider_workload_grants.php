<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());

        $schema->create('HostedProviderRegistrations', function (Blueprint $table): void {
            $table->ulid('RegistrationIdentifier')->primary();
            $table->foreignUlid('AuthenticationProviderIdentifier')
                ->unique('HostedProviderRegistrations_ProviderDefinition_UI')
                ->constrained('AuthenticationProviders', 'AuthenticationProviderIdentifier', 'HostedProviderRegistrations_ProviderDefinition_FK')
                ->cascadeOnDelete();
            $table->foreignUuid('ApplicationIdentifier')
                ->unique('HostedProviderRegistrations_Application_UI')
                ->constrained('Authenticatable', 'AuthenticatableIdentifier', 'HostedProviderRegistrations_Application_FK')
                ->cascadeOnDelete();
            $table->string('ShardIdentifier')->unique('HostedProviderRegistrations_Shard_UI');
            $table->string('ProviderIdentifier', 128)->unique('HostedProviderRegistrations_Provider_UI');
            $table->string('PackageVersion', 32);
            $table->char('PackageDigest', 64);
        });

        $schema->create('HostedProviderWorkloadLeases', function (Blueprint $table): void {
            $table->string('TokenIdentifier', 128)->primary();
            $table->foreign('TokenIdentifier', 'HostedProviderWorkloadLeases_Token_FK')
                ->references('IssuedTokenJTI')->on('IssuedTokens')->cascadeOnDelete();
            $table->foreignUlid('RegistrationIdentifier')
                ->index('HostedProviderWorkloadLeases_RegistrationIndex')
                ->constrained('HostedProviderRegistrations', 'RegistrationIdentifier', 'HostedProviderWorkloadLeases_Registration_FK')
                ->cascadeOnDelete();
            $table->string('InstanceIdentifier', 128);
            $table->string('KeyIdentifier', 128);
        });
    }

    public function down(): void
    {
        $schema = Schema::connection($this->getConnection());
        $schema->dropIfExists('HostedProviderWorkloadLeases');
        $schema->dropIfExists('HostedProviderRegistrations');
    }
};
