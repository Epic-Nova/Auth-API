<?php

namespace App\Services\Authentication;

use App\Http\Middleware\ConfirmPublishedAuthOperation;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Services\AuthDashboardSchema;
use App\Services\EndpointDiscoveryCatalog;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Str;
use RuntimeException;

final class NativeOperatorAccess
{
    use IssuedTokenTrait;
    use LoginTokenTrait;

    public const string USE = 'operator_account';

    public const string JWT_TYPE = 'operator-account+jwt';

    public const string AUDIENCE = 'com.epicnova.operator';

    public const string SCOPE = 'operator.network.access';

    public const string CLIENT = 'celestia-native';

    private const int TOKEN_SECONDS = 300;

    public function __construct(
        private PortalAccountAccess $portal,
        private LoginProfileSelection $profiles,
        private EndpointDiscoveryCatalog $catalog,
    ) {}

    /** @param array<string, mixed> $portalClaims */
    public function issue(string $account, array $portalClaims): array
    {
        $now = now()->timestamp;
        $tokenId = (string) Str::uuid();
        $payload = json_encode([
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::TOKEN_SECONDS,
            'iss' => config('auth.jwt.issuer'),
            'sub' => ['authenticatable_id:'.$account, 'account_id:'.$account],
            'aud' => [self::AUDIENCE],
            'Scopes' => [self::SCOPE],
            'jti' => $tokenId,
            'client_id' => self::CLIENT,
            'token_use' => self::USE,
            'Roles' => $portalClaims['Roles'],
            'Permissions' => $portalClaims['Permissions'],
        ] + array_intersect_key($portalClaims, ['CurrentProfile' => true]), JSON_THROW_ON_ERROR);
        $signed = $this->signJwt($payload, config('auth.jwk.kid'), self::JWT_TYPE);
        $this->ConstructIssuedToken($tokenId, null, $payload);

        return ['access_token' => $signed, 'token_type' => 'Bearer', 'expires_in' => self::TOKEN_SECONDS];
    }

    /** @param array<string, mixed> $claims */
    public function verify(array $claims, IssuedToken $token, Request $request): array
    {
        $account = $token->IssuedToAuthenticatable;
        $now = now()->timestamp;
        if ($token->TokenType !== 'Access' || $token->IssuedRefreshTokenJTI !== null
            || ! self::recognizes($claims)
            || ($claims['sub'] ?? null) !== ['authenticatable_id:'.$account, 'account_id:'.$account]
            || ($claims['iss'] ?? null) !== config('auth.jwt.issuer')
            || ($claims['client_id'] ?? null) !== self::CLIENT
            || ! is_int($claims['iat'] ?? null) || $claims['iat'] > $now
            || ! is_int($claims['nbf'] ?? null) || $claims['nbf'] > $now
            || ! is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || $claims['exp'] !== $token->TokenExpiry->timestamp || $claims['exp'] - $claims['iat'] > self::TOKEN_SECONDS
            || ! is_array($claims['Roles'] ?? null) || ! is_array($claims['Permissions'] ?? null)
            || ! $this->allowsRequest($request)) {
            throw new RuntimeException('Native operator credential is outside its allowed scope.');
        }

        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn ($query) => $query->whereNull('ClosedAt'))->find($account);
        if ($identity === null || (array_key_exists('CurrentProfile', $claims) && $this->profiles->find($account, $claims['CurrentProfile']) === null)) {
            throw new RuntimeException('Native operator identity is no longer active.');
        }

        foreach ($this->portal->privileges($identity) as $claim => $current) {
            $claims[$claim] = array_values(array_intersect($claims[$claim], $current));
        }

        return $claims;
    }

    public static function recognizes(array $claims): bool
    {
        return ($claims['token_use'] ?? null) === self::USE && ($claims['aud'] ?? null) === [self::AUDIENCE]
            && ($claims['Scopes'] ?? null) === [self::SCOPE];
    }

    public static function allowsAuthOperation(string $operation): bool
    {
        if (in_array($operation, ['authentication.logout', 'authentication.validate', 'network-admin.mesh.snapshot'], true)) {
            return true;
        }
        foreach (AuthDashboardSchema::document()['sections'] as $section) {
            if (in_array($operation, array_column($section['operations'], 'operation'), true)) {
                return true;
            }
        }

        return false;
    }

    private function allowsRequest(Request $request): bool
    {
        $route = $request->route();
        if (! $route instanceof Route) {
            return false;
        }
        $method = $request->method();
        $uri = $route->uri();
        if ($method === 'POST' && $uri === 'api/v1/internal/deployment/context') {
            return DeploymentPolicy::trustedGateway($request);
        }
        // The gateway first resolves the published route. The resolver also
        // checks the target operation against this native client's allowlist.
        if ($method === 'GET' && in_array($uri, [
            'api/v1/discovery/endpoints', 'api/v1/discovery/endpoints/{operation}', 'api/v1/discovery/endpoints/resolve',
        ], true)) {
            return $request->query('dashboard') !== 'storage';
        }
        if ($method === 'POST' && in_array($uri, ['api/v1/internal/cdn/verify', 'api/v1/internal/cdn/verify-batch'], true)) {
            // The CDN controller independently authenticates its private service credential.
            return true;
        }
        if ($uri === 'api/v1/cdn/read-policies' && in_array($method, ['GET', 'PUT', 'DELETE'], true)) {
            return true;
        }

        $headers = $request->headers->all(ConfirmPublishedAuthOperation::HEADER);
        if (count($headers) !== 1 || ! self::allowsAuthOperation($headers[0])) {
            return false;
        }
        $contract = $this->catalog->boundContract($headers[0]);

        return $contract !== null && $contract['method'] === $method && $contract['path'] === '/'.$uri;
    }
}
