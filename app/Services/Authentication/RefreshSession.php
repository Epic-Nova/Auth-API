<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\Scope;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Exception;
use Illuminate\Support\Facades\DB;

final class RefreshSession
{
    use IssuedTokenTrait, LoginTokenTrait;

    public const string TYPE = 'refresh+jwt';

    public const string AUDIENCE = 'urn:epicnova:auth:refresh';

    public function rotate(?string $credential): ?array
    {
        if ($credential === null || strlen($credential) > 8192
            || preg_match('/\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}\z/', $credential) !== 1) {
            return null;
        }

        try {
            $claims = $this->verifyAndDecodeToken($credential, ['iss', 'iat', 'nbf', 'exp', 'aud', 'jti', 'OriginalTokenJTI', 'token_use'], self::TYPE);
        } catch (Exception) {
            return null;
        }

        if ($claims['aud'] !== [self::AUDIENCE] || $claims['token_use'] !== 'refresh'
            || ! is_string($claims['jti']) || strlen($claims['jti']) > 128
            || ! is_string($claims['OriginalTokenJTI']) || strlen($claims['OriginalTokenJTI']) > 128
            || $claims['exp'] <= time()) {
            return null;
        }

        return DB::connection((new IssuedToken)->getConnectionName())->transaction(function () use ($claims): ?array {
            $session = IssuedToken::query()->where('TokenType', 'Access')
                ->where('IssuedRefreshTokenJTI', $claims['jti'])->where('TokenState', 'Active');
            $subject = (clone $session)->whereKey($claims['OriginalTokenJTI'])->value('IssuedToAuthenticatable');
            $identity = $subject === null ? null : Authenticatable::query()->find($subject);
            if ($identity === null) {
                return null;
            }
            if ($identity->AuthenticatableType === 'Account') {
                // Serialize rotation with account credential changes and bulk session revocation.
                $identity->setRelation('account', $identity->account()->with('profile')->lockForUpdate()->first());
            }

            $previous = $session->lockForUpdate()->find($claims['OriginalTokenJTI']);
            if ($previous === null || $previous->TokenState !== 'Active'
                || ! is_string($previous->IssuedRefreshTokenJTI)
                || ! hash_equals($previous->IssuedRefreshTokenJTI, $claims['jti'])
                || $previous->IssuedToAuthenticatable !== $identity->getKey()) {
                return null;
            }

            $original = json_decode($previous->TokenPayload, true);
            if (! is_array($original) || ($original['jti'] ?? null) !== $previous->getKey()
                || isset($original['client_id']) || isset($original['grant_type']) || isset($original['token_use'])
                || ! $this->activeIdentity($identity)
                || ! in_array('authenticatable_id:'.$identity->getKey(), (array) ($original['sub'] ?? []), true)) {
                return null;
            }

            $current = self::privileges($identity);
            foreach ($current as $claim => $values) {
                $current[$claim] = array_values(array_intersect($values, (array) ($original[$claim] ?? [])));
            }

            $account = $identity->account;
            $profile = $account?->profile?->ProfileIdentifier;
            $subject = ['authenticatable_id:'.$identity->getKey()];
            if ($account !== null) {
                $subject[] = 'account_id:'.$account->getKey();
            }
            if ($profile !== null) {
                $subject[] = 'profile_id:'.$profile;
            }

            $lifetime = (int) config('auth.jwt.access_ttl', 3600);
            $tokens = $this->generateTokenPair(
                $current['aud'], $current['Scopes'], $current['Permissions'], $current['Roles'], $subject,
                $lifetime, currentProfileId: $profile, requireRegistry: true,
            );

            $previous->update(['TokenState' => 'Revoked']);

            return ['token_type' => 'Bearer', 'expires_in' => $lifetime] + $tokens;
        });
    }

    public static function privileges(Authenticatable $identity): array
    {
        $identity->loadMissing(['roles.permissions', 'roles.scopes', 'permissions']);
        $roles = $identity->roles;
        $permissions = $identity->permissions->concat($roles->flatMap->permissions)->where('bIsActive', true);
        $directScopes = Scope::query()->where('bIsActive', true)
            ->whereKey($identity->permissions->where('bIsActive', true)->pluck('PermissionScope')->filter()->unique()->values()->all())
            ->pluck('ScopeIdentifier');
        $roleScopes = $roles->flatMap->scopes->where('bIsActive', true);
        $audiences = $roleScopes->pluck('ScopeShard')->filter()->unique()->values()->all();

        return [
            'aud' => $audiences === [] ? ['com.epicnova.shard.core'] : $audiences,
            'Scopes' => $roleScopes->pluck('ScopeIdentifier')->concat($directScopes)->unique()->values()->all(),
            'Permissions' => $permissions->pluck('PermissionIdentifier')->unique()->values()->all(),
            'Roles' => $roles->pluck('RoleIdentifier')->unique()->values()->all(),
        ];
    }

    private function activeIdentity(Authenticatable $identity): bool
    {
        return match ($identity->AuthenticatableType) {
            'Account' => $identity->account !== null && $identity->account->ClosedAt === null
                && ! BannedAuthenticatable::blocksGlobalAccess($identity->account->getKey()),
            'Application' => ! Server::query()->whereKey($identity->getKey())->exists(),
            default => false,
        };
    }
}
