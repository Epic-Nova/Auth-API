<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::connection('AuthConnection')->create('CdnReadPolicies', function (Blueprint $table): void {
            $table->char('AssetDigest', 64)->primary();
            $table->string('Reference', 512);
            $table->string('Version', 64);
            $table->string('Environment', 16);
            $table->string('Deployment', 16);
            $table->char('Sha256', 64);
            $table->json('GrantAccounts');
            $table->boolean('AllowAuthenticated');
        });
    }

    public function down(): void
    {
        Schema::connection('AuthConnection')->dropIfExists('CdnReadPolicies');
    }
};
