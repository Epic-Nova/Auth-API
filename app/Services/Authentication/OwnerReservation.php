<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\EmailIdentity;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Role;
use App\Services\Identity\EmailAddressRegistry;
use App\Services\InfrastructureServerProfiles;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use SensitiveParameter;

final class OwnerReservation
{
    public function __construct(
        private EmailAddressRegistry $emails,
        private ProviderVerificationClient $provider,
        private ProviderCredentialAttachments $credentials,
        private InfrastructureServerProfiles $profiles,
    ) {}

    private function reservation(): Builder
    {
        return DB::connection('AuthConnection')->table('OwnerReservations')->where('Singleton', 1);
    }

    private function digest(string $account, string $emailKey, #[SensitiveParameter] string $code): string
    {
        return hash_hmac('sha256', "nova-owner-v1|$account|$emailKey|$code", app('encrypter')->getKey());
    }

    public function reserve(string $network, string $account, string $email): string
    {
        $key = $this->emails->canonicalKey($email);
        if ($network === '' || $network !== config('infrastructure.auth_shard_identifier')
            || ! Str::isUuid($account, 4) || $key === null || strlen($email) > 254
            || ! Role::query()->whereKey(NetworkApplicationOwnership::ROLE)->exists()) {
            throw new RuntimeException('Invalid reservation.');
        }

        return DB::connection('AuthConnection')->transaction(function () use ($network, $account, $email, $key): string {
            $pending = $this->reservation()->lockForUpdate()->first();
            if (Account::withTrashed()->exists()) {
                throw new RuntimeException('Already initialized.');
            }
            $code = sprintf('%010d', random_int(0, 9999999999));
            $state = ['Failures' => 0, 'CodeMac' => $this->digest($account, $key, $code), 'ExpiresAt' => now()->addMinutes(30)->timestamp];
            if ($pending === null) {
                // Reserve the unique email index immediately, with no verified email or login credential.
                Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
                EmailIdentity::query()->create(['AuthenticatableIdentifier' => $account, 'OriginalEmailAddress' => $email, 'bIsPrimary' => true]);
                $this->reservation()->insert($state + ['Singleton' => 1, 'Network' => $network, 'AccountIdentifier' => $account, 'EmailKey' => $key]);
            } else {
                if ($pending->ClaimedAt !== null || $pending->Network !== $network || $pending->AccountIdentifier !== $account || $pending->EmailKey !== $key) {
                    throw new RuntimeException('Reservation conflict.');
                }
                $this->reservation()->update($state);
            }

            return $code;
        });
    }

    private function pending(string $email): Builder
    {
        return $this->reservation()->where('Network', config('infrastructure.auth_shard_identifier'))
            ->where('EmailKey', $this->emails->canonicalKey($email))->whereNull('ClaimedAt')
            ->whereNotNull('CodeMac')->where('Failures', '<', 5)->where('ExpiresAt', '>', now()->timestamp);
    }

    public function available(string $email): bool
    {
        return $this->pending($email)->exists();
    }

    public function claim(string $email, #[SensitiveParameter] string $code, #[SensitiveParameter] string $password): bool
    {
        return DB::connection('AuthConnection')->transaction(function () use ($email, $code, $password): bool {
            $pending = $this->pending($email)->lockForUpdate()->first();
            if ($pending === null || $pending->ExpiresAt <= now()->timestamp) {
                return false;
            }
            $account = $pending->AccountIdentifier;
            if (! hash_equals($pending->CodeMac, $this->digest($account, $pending->EmailKey, $code))) {
                $this->reservation()->increment('Failures');

                return false;
            }
            $identity = EmailIdentity::query()->where('CanonicalIdentityKey', $pending->EmailKey)
                ->where('AuthenticatableIdentifier', $account)->whereNull('VerifiedAt')->lockForUpdate()->firstOrFail();
            if (Account::withTrashed()->exists() || AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)->exists()) {
                return false;
            }

            $document = $this->provider->preparePassword($password);
            if ($document === null || $pending->ExpiresAt <= now()->timestamp) {
                return false;
            }
            $provider = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', ProviderVerificationClient::PASSWORD)
                ->where('bCanUserLoginWithProvider', true)->firstOrFail();
            Account::query()->create(['AccountIdentifier' => $account, 'Region' => 'Europe']);
            $identity->update(['VerifiedAt' => now()]);
            $this->emails->addVerifiedEmail($account, $identity->OriginalEmailAddress, $identity->VerifiedAt);
            $attachment = AttachedAuthenticationProvider::query()->create([
                'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
                'AuthenticatableIdentifier' => $account,
                'AuthenticationProviderIdentifier' => $provider->getKey(),
                'ProviderState' => 'Verified',
                'bIsPrimary' => true,
            ]);
            if (! $this->credentials->replace($attachment, null, $document)) {
                throw new RuntimeException('Credential conflict.');
            }

            $this->reservation()->update(['CodeMac' => null, 'ClaimedAt' => now()->timestamp]);
            // Restrictions uses a separate connection. Grant last, idempotently, before login becomes visible.
            DB::connection('RestrictionsConnection')->transaction(function () use ($account): void {
                AuthenticatableRoleReference::query()->firstOrCreate(
                    ['AuthenticatableIdentifier' => $account, 'RoleIdentifier' => NetworkApplicationOwnership::ROLE],
                    ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
                );
                $this->profiles->bindToActivatedOwner();
            });

            return true;
        });
    }
}
