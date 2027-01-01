<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->create('OAuthGrants', function (Blueprint $table): void {
            $table->uuid('RequestIdentifier')->primary();
            $table->uuid('GrantIdentifier')->nullable()->unique();
            $table->uuid('AccountIdentifier');
            $table->ulid('ProfileIdentifier')->nullable();
            $table->uuid('PortalClientIdentifier');
            $table->char('ContextRevision', 64);
            $table->char('ClientRevision', 64);
            $table->json('Review');
            $table->string('State', 12);
            $table->unsignedBigInteger('ExpiresAt');
            $table->index(['AccountIdentifier', 'State', 'ExpiresAt']);
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('OAuthGrants');
    }
};
