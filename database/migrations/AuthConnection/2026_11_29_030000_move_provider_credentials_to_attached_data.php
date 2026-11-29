<?php

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Services\Authentication\ProviderCredentialAttachments;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $database = DB::connection($this->getConnection());
        $store = app(ProviderCredentialAttachments::class);
        $database->transaction(function () use ($database, $store): void {
            $database->table('AttachableData')->insertOrIgnore([
                'AttachableDataName' => AttachableData::PROVIDER_CREDENTIALS,
                'AttachableDataCategory' => 'Authentication',
                'AttachableDataDescription' => 'Sealed credential documents owned by registered authentication providers.',
                'AttachableForType' => 'Account',
                'AccessType' => 'NoAccess',
                'bCanHaveMultiple' => false,
                'MaxAllowedCharacters' => 65536,
            ]);

            AttachedAuthenticationProvider::query()->with('authenticationProvider')
                ->where('ProviderState', 'Verified')->whereNotNull('ProviderData')
                ->whereHas('authenticatable', fn ($identity) => $identity->where('AuthenticatableType', 'Account'))
                ->chunkById(100, function ($enrollments) use ($store): void {
                    foreach ($enrollments as $enrollment) {
                        $data = json_decode($enrollment->ProviderData, true);
                        $provider = $enrollment->authenticationProvider?->ProviderFriendlyIdentifier;
                        $document = match ($provider) {
                            'com.epicnova.authentication_provider.password' => $this->password($data),
                            'com.epicnova.authentication_provider.totp' => $this->totp($data),
                            default => null,
                        };
                        if ($document !== null && $store->read($enrollment) === null) {
                            $store->replace($enrollment, null, json_encode($document, JSON_THROW_ON_ERROR));
                        }
                    }
                }, 'AttachedAuthenticationProviderIdentifier');
        });
    }

    public function down(): void
    {
        // Provider-managed changes persist across application version rollbacks.
    }

    private function password(mixed $data): ?array
    {
        $hash = $data['password_hash'] ?? null;

        return is_string($hash) ? ['version' => 1, 'password_hash' => $hash] : null;
    }

    private function totp(mixed $data): ?array
    {
        $ciphertext = $data['totp_secret_ciphertext'] ?? null;
        if (! is_string($ciphertext)) {
            return null;
        }
        $step = $data['totp_last_accepted_timestep'] ?? null;

        return ['version' => 1, 'secret' => Crypt::decryptString($ciphertext), 'last_accepted_timestep' => is_int($step) && $step >= 0 ? $step : null];
    }
};
