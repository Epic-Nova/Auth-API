<?php

use App\Models\Authentication\AttachableData;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $database = DB::connection($this->getConnection());
        $registry = app(EmailAddressRegistry::class);
        $database->transaction(function () use ($database, $registry): void {
            $database->table('AttachableData')->insert([
                'AttachableDataName' => AttachableData::ACCOUNT_EMAIL,
                'AttachableDataCategory' => 'Authentication',
                'AttachableDataDescription' => 'Account email identities managed by Auth.',
                'AttachableForType' => 'Account',
                'AccessType' => 'NoAccess',
                'bCanHaveMultiple' => false,
                'MaxAllowedCharacters' => 131072,
            ]);
            $database->table('EmailIdentities')->select('AuthenticatableIdentifier')->distinct()
                ->chunkById(100, function (Collection $accounts) use ($database, $registry): void {
                    $indexed = $database->table('EmailIdentities')->whereIn('AuthenticatableIdentifier', $accounts->pluck('AuthenticatableIdentifier'))
                        ->orderBy('EmailIdentityIdentifier')->get()->groupBy('AuthenticatableIdentifier');
                    foreach ($indexed as $account => $identities) {
                        $registry->storeEntries($account, $identities->map(static fn (object $identity): array => [
                            'identity' => $identity->EmailIdentityIdentifier,
                            'email' => $identity->OriginalEmailAddress,
                            'primary' => (bool) $identity->bIsPrimary,
                            'verified_at' => $identity->VerifiedAt,
                        ])->values()->all());
                    }
                }, 'AuthenticatableIdentifier');
        });
    }

    public function down(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')
            ->where('AttachableDataName', AttachableData::ACCOUNT_EMAIL)->where('AccessType', 'NoAccess')->delete();
    }
};
