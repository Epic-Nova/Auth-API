<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->table('AuthenticationProviders', function (Blueprint $table): void {
            $table->enum('LoginFactorStage', ['Primary', 'Secondary'])->nullable();
            $table->enum('LoginFactorChannel', ['Password', 'Email', 'SMS', 'Authenticator'])->nullable();
        });

        $database = DB::connection($this->getConnection());
        $database->table('AuthenticationProviders')
            ->where('ProviderFriendlyIdentifier', 'com.epicnova.authentication_provider.password')
            ->update(['LoginFactorStage' => 'Primary', 'LoginFactorChannel' => 'Password']);
        $database->table('AuthenticationProviders')
            ->where('ProviderFriendlyIdentifier', 'com.epicnova.authentication_provider.totp')
            ->update(['LoginFactorStage' => 'Secondary', 'LoginFactorChannel' => 'Authenticator']);
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->table('AuthenticationProviders', function (Blueprint $table): void {
            $table->dropColumn(['LoginFactorStage', 'LoginFactorChannel']);
        });
    }
};
