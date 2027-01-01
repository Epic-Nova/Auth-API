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

final class NativeDeviceApprovalAccess
{
    use IssuedTokenTrait;
    use LoginTokenTrait;

    public const string USE = 'native_device_approval';

    public const string JWT_TYPE = 'native-device-approval+jwt';

    public const string AUDIENCE = 'com.epicnova.native-device-approval';

    private const string SCOPE = 'native.device.approve';

    private const int TOKEN_SECONDS = 300;

    public function __construct(private PortalAccountAccess $portal, private LoginProfileSelection $profiles) {}

    public function allows(OAuthClient $client): bool
    {
        $path = config('native-login.novaverse_client_id_file');
        if (config('infrastructure.dev_sandbox') !== 'development' || ! $client->IsActive || $client->isSyntheticProbe()
            || ! is_string($path) || ! is_file($path) || ! is_readable($path)) {
            return false;
        }
        $configured = trim((string) file_get_contents($path, length: 128));

        return Str::isUuid($configured) && hash_equals($configured, $client->getKey());
    }

    /** @return array{access_token: string, expires_in: int} */
    public function issue(Authenticatable $identity, OAuthClient $client, ?Profile $profile): array
    {
        $account = $identity->getKey();
        if ($identity->AuthenticatableType !== 'Account' || ! $this->allows($client)
            || ($profile !== null && $profile->AccountIdentifier !== $account)) {
            throw new RuntimeException('Native device approval requires the configured Novaverse client and a verified Account.');
        }
        $now = now()->timestamp;
        $id = (string) Str::uuid();
        $payload = json_encode([
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::TOKEN_SECONDS,
            'iss' => config('auth.jwt.issuer'),
            'sub' => ['authenticatable_id:'.$account, 'account_id:'.$account],
            'aud' => [self::AUDIENCE],
            'Scopes' => [self::SCOPE],
            'jti' => $id,
            'client_id' => $client->getKey(),
            'token_use' => self::USE,
        ] + ($profile === null ? [] : ['CurrentProfile' => $profile->getKey()]) + $this->portal->privileges($identity), JSON_THROW_ON_ERROR);
        $signed = $this->signJwt($payload, config('auth.jwk.kid'), self::JWT_TYPE);
        $this->ConstructIssuedToken($id, null, $payload);

        return ['access_token' => $signed, 'expires_in' => self::TOKEN_SECONDS];
    }

    /** @param array<string, mixed> $claims */
    public function verify(array $claims, IssuedToken $token): array
    {
        $account = $token->IssuedToAuthenticatable;
        $now = now()->timestamp;
        if ($token->TokenType !== 'Access' || $token->IssuedRefreshTokenJTI !== null
            || ($claims['token_use'] ?? null) !== self::USE
            || ($claims['aud'] ?? null) !== [self::AUDIENCE]
            || ($claims['Scopes'] ?? null) !== [self::SCOPE]
            || ($claims['sub'] ?? null) !== ['authenticatable_id:'.$account, 'account_id:'.$account]
            || ($claims['iss'] ?? null) !== config('auth.jwt.issuer')
            || ! is_string($claims['client_id'] ?? null) || ! Str::isUuid($claims['client_id'])
            || ! is_int($claims['iat'] ?? null) || $claims['iat'] > $now
            || ! is_int($claims['nbf'] ?? null) || $claims['nbf'] > $now
            || ! is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || $claims['exp'] !== $token->TokenExpiry->timestamp || $claims['exp'] - $claims['iat'] > self::TOKEN_SECONDS
            || ! is_array($claims['Roles'] ?? null) || ! is_array($claims['Permissions'] ?? null)) {
            throw new RuntimeException('Invalid native device approval credential.');
        }
        $client = OAuthClient::query()->find($claims['client_id']);
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn ($query) => $query->whereNull('ClosedAt'))->find($account);
        if ($client === null || ! $this->allows($client) || $identity === null
            || (array_key_exists('CurrentProfile', $claims) && $this->profiles->find($account, $claims['CurrentProfile']) === null)) {
            throw new RuntimeException('Native device approval credential is no longer active.');
        }

        foreach ($this->portal->privileges($identity) as $claim => $current) {
            $claims[$claim] = array_values(array_intersect($claims[$claim], $current));
        }

        return $claims;
    }
}
