<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        if (! $schema->hasIndex('Accounts', ['AccountIdentifier'], 'unique')) {
            $schema->table('Accounts', function (Blueprint $table): void {
                $table->unique('AccountIdentifier', 'auth_owner_account_identity');
            });
        }
        if (! $schema->hasColumn('Authenticatable', 'ApplicationOwnerAccountIdentifier')) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->uuid('ApplicationOwnerAccountIdentifier')->nullable();
            });
        }
        if (! $schema->hasIndex('Authenticatable', 'auth_owned_applications')) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->index(
                    ['ApplicationOwnerAccountIdentifier', 'AuthenticatableType', 'DeletedAt', 'AuthenticatableIdentifier'],
                    'auth_owned_applications',
                );
            });
        }
        if (! $this->ownerForeignKeyExists($schema)) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->foreign('ApplicationOwnerAccountIdentifier')
                    ->references('AccountIdentifier')->on('Accounts')->nullOnDelete();
            });
        }
    }

    public function down(): void
    {
        $schema = Schema::connection($this->getConnection());
        if ($this->ownerForeignKeyExists($schema)) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->dropForeign(['ApplicationOwnerAccountIdentifier']);
            });
        }
        if ($schema->hasIndex('Authenticatable', 'auth_owned_applications')) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->dropIndex('auth_owned_applications');
            });
        }
        if ($schema->hasColumn('Authenticatable', 'ApplicationOwnerAccountIdentifier')) {
            $schema->table('Authenticatable', function (Blueprint $table): void {
                $table->dropColumn('ApplicationOwnerAccountIdentifier');
            });
        }
        if ($schema->hasIndex('Accounts', 'auth_owner_account_identity')) {
            $legacyIndexPresent = array_any($schema->getIndexes('Accounts'), static fn (array $index): bool => $index['name'] !== 'auth_owner_account_identity'
                && ($index['columns'][0] ?? null) === 'AccountIdentifier');
            if (! $legacyIndexPresent && in_array($schema->getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
                // InnoDB can replace the original Accounts foreign-key index with the unique one.
                $schema->table('Accounts', function (Blueprint $table): void {
                    $table->index('AccountIdentifier', 'accounts_accountidentifier_foreign');
                });
            }
            $schema->table('Accounts', function (Blueprint $table): void {
                $table->dropUnique('auth_owner_account_identity');
            });
        }
    }

    private function ownerForeignKeyExists(Builder $schema): bool
    {
        return array_any($schema->getForeignKeys('Authenticatable'), static fn (array $key): bool =>
            $key['columns'] === ['ApplicationOwnerAccountIdentifier']);
    }
};
