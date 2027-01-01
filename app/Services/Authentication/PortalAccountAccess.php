<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Support\Str;
use RuntimeException;

final class PortalAccountAccess
{
    use IssuedTokenTrait;
    use LoginTokenTrait;

    public const string AUDIENCE = 'com.epicnova.portal';

    public const string USE = 'portal_account';

    public const string APPROVAL_USE = 'oauth_grant_approval';

    public const string APPROVAL_TYPE = 'oauth-grant-approval+jwt';

    private const string APPROVAL_AUDIENCE = 'nova.grants.approval';

    private const string APPROVAL_SCOPE = 'oauth.grants.decision';

    private const string SCOPE = 'portal.network.read';

    public function __construct(private LoginProfileSelection $profiles) {}

    public function allows(OAuthClient $client): bool
    {
        $path = getenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE');
        $configured = is_string($path) && is_file($path) && is_readable($path)
            ? trim((string) file_get_contents($path, length: 128))
            : '';

        return Str::isUuid($configured)
            && $configured === $client->OAuthClientIdentifier
            && $client->IsActive
            && $client->AllowedScopes === [self::SCOPE]
            && $client->AllowedAudiences === [self::AUDIENCE];
    }

    /** @return array{access_token: string, expires_in: int} */
    public function issue(Authenticatable $identity, OAuthClient $client, ?Profile $profile = null, ?string $oauthGrantRequestId = null): array
    {
        if ($identity->AuthenticatableType !== 'Account' || ! $this->allows($client)) {
            throw new RuntimeException('Portal access requires the configured client and a verified Account.');
        }

        $identifier = $identity->getKey();
        if ($profile !== null && $profile->AccountIdentifier !== $identifier) {
            throw new RuntimeException('The selected profile does not belong to the verified Account.');
        }

        $approval = $oauthGrantRequestId !== null;
        $lifetime = max(1, min((int) $client->AccessTokenTtlSeconds, $approval ? 120 : 300));
        $now = now()->timestamp;
        $tokenId = (string) Str::uuid();
        $payload = json_encode([
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $lifetime,
            'iss' => config('auth.jwt.issuer'),
            'sub' => ['authenticatable_id:'.$identifier, 'account_id:'.$identifier],
            'aud' => [$approval ? self::APPROVAL_AUDIENCE : self::AUDIENCE],
            'Scopes' => [$approval ? self::APPROVAL_SCOPE : self::SCOPE],
            'jti' => $tokenId,
            'client_id' => $client->OAuthClientIdentifier,
            'token_use' => $approval ? self::APPROVAL_USE : self::USE,
        ] + ($approval ? ['oauth_grant_request_id' => $oauthGrantRequestId] : []) + ($profile === null ? [] : ['CurrentProfile' => $profile->getKey()]) + $this->privileges($identity), JSON_THROW_ON_ERROR);
        $signed = $this->signJwt($payload, config('auth.jwk.kid'), $approval ? self::APPROVAL_TYPE : null);
        $this->ConstructIssuedToken($tokenId, null, $payload);

        return ['access_token' => $signed, 'expires_in' => $lifetime];
    }

    public function verify(array $payload, IssuedToken $token): array
    {
        $identifier = $token->IssuedToAuthenticatable;
        $now = now()->timestamp;
        $approval = ($payload['token_use'] ?? null) === self::APPROVAL_USE;
        if ($approval && (request()->method() !== 'POST' || request()->route()?->uri() !== 'api/v1/oauth/grants/decision'
            || request()->json('decision') !== 'approve' || ! is_string($payload['oauth_grant_request_id'] ?? null)
            || request()->json('request_id') !== $payload['oauth_grant_request_id']
            || ! is_int($payload['iat'] ?? null) || $payload['iat'] > $now || $payload['iat'] < $now - 120)) {
            throw new RuntimeException('Consent credential outside its allowed scope.');
        }
        if ($token->IssuedRefreshTokenJTI !== null || ($payload['sub'] ?? null) !== ['authenticatable_id:'.$identifier, 'account_id:'.$identifier]
            || ($payload['aud'] ?? null) !== [$approval ? self::APPROVAL_AUDIENCE : self::AUDIENCE]
            || ($payload['Scopes'] ?? null) !== [$approval ? self::APPROVAL_SCOPE : self::SCOPE]
            || ($payload['iss'] ?? null) !== config('auth.jwt.issuer')
            || ! is_int($payload['nbf'] ?? null) || $payload['nbf'] > $now
            || ! is_int($payload['exp'] ?? null) || $payload['exp'] <= $now
            || ! is_string($payload['client_id'] ?? null)
            || ! is_array($payload['Roles'] ?? null) || ! is_array($payload['Permissions'] ?? null)) {
            throw new RuntimeException('Invalid Portal Account credential.');
        }

        $client = OAuthClient::query()->find($payload['client_id']);
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn ($query) => $query->whereNull('ClosedAt'))->find($identifier);
        if ($client === null || ! $this->allows($client) || $identity === null) {
            throw new RuntimeException('Portal Account credential no longer active.');
        }
        if (array_key_exists('CurrentProfile', $payload) && $this->profiles->find($identifier, $payload['CurrentProfile']) === null) {
            throw new RuntimeException('Portal Account profile no longer active.');
        }

        foreach ($this->privileges($identity) as $claim => $identifiers) {
            $payload[$claim] = array_values(array_intersect($payload[$claim], $identifiers));
        }

        return $payload;
    }

    /** @return array{Roles: list<string>, Permissions: list<string>} */
    public function privileges(Authenticatable $identity): array
    {
        $identity->load(['roles.permissions', 'permissions']);

        return [
            'Roles' => $identity->roles->pluck('RoleIdentifier')->unique()->values()->all(),
            'Permissions' => $identity->permissions->concat($identity->roles->flatMap->permissions)
                ->where('bIsActive', true)->pluck('PermissionIdentifier')->unique()->values()->all(),
        ];
    }
}
