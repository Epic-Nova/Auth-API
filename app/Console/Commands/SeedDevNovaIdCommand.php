<?php

namespace App\Console\Commands;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\EmailIdentity;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Role;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\PasswordResetService;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\Identity\EmailAddressRegistry;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;

final class SeedDevNovaIdCommand extends Command
{
    private const string FIXTURE_ACCOUNT = '42b277cc-7c7e-427c-b64a-60505d2555cb';

    protected $signature = 'infra:seed-dev-nova-id';

    protected $description = 'Create the development sandbox Nova ID fixture Account';

    public function handle(EmailAddressRegistry $emails, ProviderCredentialAttachments $credentials): int
    {
        if (! PasswordResetService::isSandboxDev()) {
            $this->error('This command requires the development sandbox.');

            return self::FAILURE;
        }

        try {
            DB::connection('AuthConnection')->transaction(function () use ($emails, $credentials): void {
                $email = 'admin@admin.com';
                $account = self::FIXTURE_ACCOUNT;
                $identity = EmailIdentity::query()->where('CanonicalIdentityKey', $emails->canonicalKey($email))->first();
                if ($identity !== null && $identity->AuthenticatableIdentifier !== $account) {
                    throw new RuntimeException('The development email already belongs to another Account.');
                }

                $authenticatable = Authenticatable::query()->firstOrCreate(
                    ['AuthenticatableIdentifier' => $account], ['AuthenticatableType' => 'Account'],
                );
                if ($authenticatable->AuthenticatableType !== 'Account') {
                    throw new RuntimeException('The development identity is reserved for an Account.');
                }

                Account::query()->firstOrCreate(['AccountIdentifier' => $account], ['Region' => 'Europe']);
                $emails->addVerifiedEmail($account, $email, now());

                $provider = AuthenticationProvider::query()->firstOrCreate(
                    ['ProviderFriendlyIdentifier' => ProviderVerificationClient::PASSWORD],
                    [
                        'AuthenticationProviderIdentifier' => (string) Str::ulid(),
                        'ProviderDescription' => 'Hosted Nova ID Password Provider.',
                        'ProviderLocation' => 'Remote',
                        'ProviderState' => 'PublicAvailable',
                        'bCanUserLoginWithProvider' => true,
                        ...LoginFactorPolicy::defaultAttributes(ProviderVerificationClient::PASSWORD),
                    ],
                );
                $credential = AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)
                    ->where('AuthenticationProviderIdentifier', $provider->getKey())->first();
                if ($credential === null) {
                    $credential = AttachedAuthenticationProvider::query()->create([
                        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
                        'AuthenticatableIdentifier' => $account,
                        'AuthenticationProviderIdentifier' => $provider->getKey(),
                        'ProviderState' => 'Verified',
                        'bIsPrimary' => true,
                    ]);
                }
                if ($credentials->read($credential) === null) {
                    $file = config('authentication-providers.development_credential_file');
                    $document = is_string($file) && is_file($file) ? @file_get_contents($file, length: 1025) : false;
                    if (! is_string($document) || ! $credentials->replace($credential, null, $document)) {
                        throw new RuntimeException('The hosted password provider fixture is unavailable.');
                    }
                }
            }, 3);

            if (! Role::query()->whereKey(NetworkApplicationOwnership::ROLE)->exists()) {
                throw new RuntimeException('The Network Administrator role has not been seeded.');
            }

            AuthenticatableRoleReference::query()->firstOrCreate(
                ['AuthenticatableIdentifier' => self::FIXTURE_ACCOUNT, 'RoleIdentifier' => NetworkApplicationOwnership::ROLE],
                ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
            );
        } catch (RuntimeException) {
            $this->error('The development Account could not be provisioned.');

            return self::FAILURE;
        }

        $this->info('Development Nova ID Account is provisioned.');

        return self::SUCCESS;
    }
}
