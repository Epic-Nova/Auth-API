<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\EmailIdentity;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\Role;
use App\Services\Identity\EmailAddressRegistry;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use SensitiveParameter;

final class AccountInvitations
{
    public function __construct(
        private EmailAddressRegistry $emails,
        private RegistrationProvider $activation,
        private ProviderVerificationClient $passwords,
        private ProviderCredentialAttachments $credentials,
        private NetworkApplicationOwnership $access,
    ) {}

    private function invitations(): Builder
    {
        return DB::connection('AuthConnection')->table('AccountInvitations')
            ->where('Network', config('infrastructure.auth_shard_identifier'));
    }

    public function roles(): array
    {
        // Do not turn a single transferable code into a platform or workload credential.
        return Role::query()->where('RoleIdentifier', 'like', 'com.epicnova.roles.%')
            ->where('RoleIdentifier', '!=', NetworkApplicationOwnership::PLATFORM_ADMIN)
            ->orderBy('RoleIdentifier')->limit(256)->pluck('RoleIdentifier')->all();
    }

    public function inventory(int $page): array
    {
        $pending = $this->invitations()->join('EmailIdentities as email', function ($join): void {
            $join->on('email.AuthenticatableIdentifier', '=', 'AccountInvitations.AccountIdentifier')
                ->on('email.CanonicalIdentityKey', '=', 'AccountInvitations.EmailKey');
        })->whereNull('email.VerifiedAt')->orderByDesc('ExpiresAt')->orderBy('AccountIdentifier')
            ->paginate(25, ['AccountIdentifier', 'OriginalEmailAddress', 'RequestedRoles', 'Remaining', 'ExpiresAt'], 'page', $page);

        return ['available_roles' => $this->roles(), 'provider_ready' => $this->activation->installed(),
            'page' => $pending->currentPage(), 'pages' => $pending->lastPage(),
            'invitations' => array_map(static fn ($row) => [
                'id' => $row->AccountIdentifier, 'email' => $row->OriginalEmailAddress,
                'roles' => json_decode($row->RequestedRoles, true, 3, JSON_THROW_ON_ERROR),
                'expires_at' => (int) $row->ExpiresAt,
                'state' => ! $row->Remaining ? 'disabled' : ($row->ExpiresAt <= now()->timestamp ? 'expired' : 'pending'),
            ], $pending->items())];
    }

    private function binding(object $row): string
    {
        return hash('sha256', json_encode([$row->Network, $row->AccountIdentifier, $row->EmailKey,
            $row->IssuedBy, json_decode($row->RequestedRoles, true, 3, JSON_THROW_ON_ERROR)], JSON_THROW_ON_ERROR));
    }

    public function issue(string $actor, string $email, array $roles, ?string $replace): array
    {
        $key = $this->emails->canonicalKey($email);
        $network = config('infrastructure.auth_shard_identifier');
        abort_unless(is_string($network) && $network !== '' && $this->activation->installed(), 503);
        abort_if(! $key || array_diff($roles, $this->roles()), 422);
        sort($roles);

        return DB::connection('AuthConnection')->transaction(function () use ($key, $network, $actor, $email, $roles, $replace): array {
            $identity = EmailIdentity::query()->where('CanonicalIdentityKey', $key)->lockForUpdate()->first();
            if ($replace === null) {
                abort_if($identity !== null, 409);
                $id = (string) Str::uuid();
                Authenticatable::query()->create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Account']);
                EmailIdentity::query()->create(['AuthenticatableIdentifier' => $id, 'OriginalEmailAddress' => $email, 'bIsPrimary' => true]);
            } else {
                $id = $replace;
                abort_unless($identity && ! $identity->VerifiedAt && $identity->AuthenticatableIdentifier === $id
                    && $this->invitations()->where('EmailKey', $key)->where('AccountIdentifier', $id)->lockForUpdate()->first()
                    && ! Account::withTrashed()->whereKey($id)->exists(), 409);
            }
            $record = ['AccountIdentifier' => $id, 'Network' => $network, 'EmailKey' => $key, 'IssuedBy' => $actor,
                'RequestedRoles' => json_encode($roles, JSON_THROW_ON_ERROR)];
            $ticket = $this->activation->issue($this->binding((object) $record));
            $record += ['ExpiresAt' => $ticket['expires_at'], 'Remaining' => $ticket['attempts'],
                'Credential' => Crypt::encryptString($ticket['replacement_document'])];
            if ($replace === null) {
                $this->invitations()->insert($record);
            } else {
                $this->invitations()->where('AccountIdentifier', $id)->update($record);
            }

            return ['id' => $id, 'code' => $ticket['code'], 'expires_at' => $ticket['expires_at']];
        });
    }

    public function revoke(string $id): void
    {
        // Reserve the email until an administrator explicitly reissues the invitation.
        $this->invitations()->where('AccountIdentifier', $id)->update(['Credential' => null, 'Remaining' => 0]);
    }

    private function active(string $email): Builder
    {
        return $this->invitations()->where('EmailKey', $this->emails->canonicalKey($email))
            ->whereNotNull('Credential')->where('Remaining', '>', 0)->where('ExpiresAt', '>', now()->timestamp);
    }

    public function available(string $email): bool
    {
        return $this->active($email)->exists();
    }

    public function claim(string $email, #[SensitiveParameter] string $code, #[SensitiveParameter] string $password): bool
    {
        return DB::connection('AuthConnection')->transaction(function () use ($email, $code, $password): bool {
            $identity = EmailIdentity::query()->where('CanonicalIdentityKey', $this->emails->canonicalKey($email))
                ->whereNull('VerifiedAt')->lockForUpdate()->first();
            $row = $this->active($email)->lockForUpdate()->first();
            if (! $row || ! $identity || $identity->AuthenticatableIdentifier !== $row->AccountIdentifier) {
                return false;
            }
            $id = $row->AccountIdentifier;
            if (! $this->activation->verify($this->binding($row), Crypt::decryptString($row->Credential), $code)) {
                $this->invitations()->where('AccountIdentifier', $id)->update([
                    'Remaining' => $row->Remaining - 1, 'Credential' => $row->Remaining === 1 ? null : $row->Credential,
                ]);

                return false;
            }
            $roles = json_decode($row->RequestedRoles, true, 3, JSON_THROW_ON_ERROR);
            if ($this->access->eligibleOwner($row->IssuedBy, role: NetworkApplicationOwnership::PLATFORM_ADMIN) === null
                || BannedAuthenticatable::blocksGlobalAccess($row->IssuedBy) || BannedAuthenticatable::blocksGlobalAccess($id)
                || array_diff($roles, $this->roles()) || Account::withTrashed()->whereKey($id)->exists()
                || AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $id)->exists()) {
                return false;
            }
            $document = $this->passwords->preparePassword($password);
            if ($document === null || $row->ExpiresAt <= now()->timestamp) {
                return false;
            }
            $provider = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', ProviderVerificationClient::PASSWORD)
                ->where('bCanUserLoginWithProvider', true)->sole();
            Account::query()->create(['AccountIdentifier' => $id, 'Region' => 'Europe']);
            $identity->update(['VerifiedAt' => now()]);
            $this->emails->addVerifiedEmail($id, $identity->OriginalEmailAddress, $identity->VerifiedAt);
            $attached = AttachedAuthenticationProvider::query()->create([
                'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(), 'AuthenticatableIdentifier' => $id,
                'AuthenticationProviderIdentifier' => $provider->getKey(), 'ProviderState' => 'Verified', 'bIsPrimary' => true,
            ]);
            if (! $this->credentials->replace($attached, null, $document)) {
                throw new RuntimeException('Password enrollment conflict.');
            }
            $this->invitations()->where('AccountIdentifier', $id)->delete();
            // The account remains invisible until the outer Auth transaction commits.
            DB::connection('RestrictionsConnection')->transaction(function () use ($roles, $id): void {
                $existing = AuthenticatableRoleReference::query()->where('AuthenticatableIdentifier', $id)
                    ->lockForUpdate()->pluck('RoleIdentifier')->all();
                if (array_diff($existing, $roles)) {
                    throw new RuntimeException('Unexpected pending grants.');
                }
                foreach ($roles as $role) {
                    AuthenticatableRoleReference::query()->firstOrCreate(
                        ['AuthenticatableIdentifier' => $id, 'RoleIdentifier' => $role],
                        ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
                    );
                }
            });

            return true;
        });
    }
}
