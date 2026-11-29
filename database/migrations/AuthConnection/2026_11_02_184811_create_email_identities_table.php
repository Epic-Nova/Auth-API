<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    /**
     * Run the migrations.
     */
    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        $usesMySql = in_array($schema->getConnection()->getDriverName(), ['mysql', 'mariadb'], true);

        $schema->create('EmailIdentities', function (Blueprint $table) use ($usesMySql): void {
            $table->ulid('EmailIdentityIdentifier')->primary();

            $table->foreignUuid('AuthenticatableIdentifier')
                ->constrained('Authenticatable', 'AuthenticatableIdentifier')
                ->cascadeOnDelete()
                ->cascadeOnUpdate();

            $table->string('OriginalEmailAddress', 320)
                ->comment('Unmodified address used for display, audit, and mail delivery.');

            $key = $table->char('CanonicalIdentityKey', 64)
                ->unique('EmailIdentities_CanonicalIdentityKey_UI')
                ->comment('SHA-256 identity key produced by the central provider-aware normalizer.');
            if ($usesMySql) {
                $key->charset('ascii')->collation('ascii_bin');
            }

            $table->boolean('bIsPrimary')->default(false);
            $table->timestamp('VerifiedAt')->nullable();
            $table->timestamp('CreatedAt')->useCurrent();
            $table->timestamp('UpdatedAt')->useCurrent()->useCurrentOnUpdate();

            $table->index(
                ['AuthenticatableIdentifier', 'bIsPrimary'],
                'EmailIdentities_Authenticatable_Index'
            );
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists('EmailIdentities');
    }
};
