<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->create('PasswordResetTokens', function (Blueprint $table): void {
            $table->foreignUuid('AccountIdentifier')->primary()->constrained('Accounts', 'AccountIdentifier')->cascadeOnDelete();
            $table->char('TokenDigest', 64)->unique('PasswordResetTokens_Digest_UI');
            $table->uuid('ClientIdentifier');
            $table->ulid('EmailIdentityIdentifier');
            $table->char('EmailIdentityKey', 64);
            $table->ulid('PasswordAttachmentIdentifier');
            $table->char('CredentialFingerprint', 64);
            $table->unsignedBigInteger('ExpiresAt')->index();
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('PasswordResetTokens');
    }
};
