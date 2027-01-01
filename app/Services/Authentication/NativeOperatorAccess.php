<?php

namespace App\Services\Authentication;

use App\Http\Middleware\ConfirmPublishedAuthOperation;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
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

    /** Adding a web dashboard action must never expand an issued native token's scope. */
    private const array AUTH_OPERATIONS = [
        'accounts.delete', 'accounts.invitations.issue', 'accounts.invitations.list', 'accounts.invitations.revoke',
        'accounts.list', 'accounts.lookup', 'accounts.notes.create', 'accounts.notes.delete', 'accounts.notes.list',
        'accounts.notes.lookup', 'accounts.notes.update', 'accounts.roles.assign', 'accounts.roles.list',
        'accounts.show', 'accounts.update',
        'approval-entities.create', 'approval-entities.data.create', 'approval-entities.data.delete',
        'approval-entities.data.list', 'approval-entities.data.update', 'approval-entities.delete',
        'approval-entities.list', 'approval-entities.show', 'approval-entities.update',
        'attachable-data.temporary.detach', 'attachable-data.temporary.update', 'attachable-data.types.create',
        'attachable-data.types.delete', 'attachable-data.types.list', 'attachable-data.types.lookup',
        'attachable-data.types.update', 'attachable-data.values.attach', 'attachable-data.values.detach',
        'authentication-providers.attachments.create', 'authentication-providers.attachments.delete',
        'authentication-providers.attachments.list', 'authentication-providers.attachments.update',
        'authentication-providers.blacklist.create', 'authentication-providers.blacklist.delete',
        'authentication-providers.blacklist.list', 'authentication-providers.contracts', 'authentication-providers.create',
        'authentication-providers.delete', 'authentication-providers.list', 'authentication-providers.show',
        'authentication-providers.update',
        'authentication.audit.updates', 'authentication.logout', 'authentication.tokens.list',
        'authentication.tokens.revoke', 'authentication.tokens.revoke-all', 'authentication.validate',
        'authorisation.permissions.create', 'authorisation.permissions.delete', 'authorisation.permissions.list',
        'authorisation.permissions.lookup', 'authorisation.permissions.update', 'authorisation.roles.create',
        'authorisation.roles.delete', 'authorisation.roles.list', 'authorisation.roles.show', 'authorisation.roles.update',
        'authorisation.scopes.create', 'authorisation.scopes.delete', 'authorisation.scopes.list',
        'authorisation.scopes.lookup', 'authorisation.scopes.update',
        'bans.appeals.create', 'bans.appeals.delete', 'bans.appeals.list', 'bans.appeals.lookup',
        'bans.appeals.update', 'bans.create', 'bans.delete', 'bans.evidence.create', 'bans.evidence.delete',
        'bans.evidence.list', 'bans.evidence.lookup', 'bans.evidence.update', 'bans.list', 'bans.lookup',
        'bans.show', 'bans.update',
        'network-admin.mesh.snapshot', 'network-admin.server-profiles.attachments', 'network-admin.server-profiles.create',
        'network-admin.server-profiles.create-hosted', 'network-admin.server-profiles.list', 'network-admin.server-profiles.show',
        'network-admin.server-profiles.temporary', 'network-admin.server-profiles.update',
        'oauth-management.clients.create', 'oauth-management.clients.delete', 'oauth-management.clients.list',
        'oauth-management.clients.show', 'oauth-management.clients.update',
        'profiles.create', 'profiles.delete', 'profiles.list', 'profiles.lookup', 'profiles.rejections.create',
        'profiles.rejections.delete', 'profiles.rejections.lookup', 'profiles.reservations.create',
        'profiles.reservations.delete', 'profiles.reservations.lookup', 'profiles.show', 'profiles.update',
        'shards.create', 'shards.delete', 'shards.list', 'shards.lookup', 'shards.show', 'shards.update',
    ];

    public function __construct(
        private PortalAccountAccess $portal,
        private LoginProfileSelection $profiles,
        private EndpointDiscoveryCatalog $catalog,
    ) {}

    /** @param array<string, mixed> $portalClaims */
    public function issue(string $account, array $portalClaims): array
    {
        return $this->issueBound($account, $portalClaims, (string) Str::uuid(), PHP_INT_MAX);
    }

    /** Keep native and portal credentials short, including the final partial interval. */
    public function issueBound(string $account, array $portalClaims, string $tokenId, int $deadline): array
    {
        $now = now()->timestamp;
        $lifetime = min(self::TOKEN_SECONDS, $deadline - $now);
        if ($lifetime < 1) {
            throw new RuntimeException('Operator approval expired.');
        }
        $payload = json_encode([
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $lifetime,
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

        return ['access_token' => $signed, 'token_type' => 'Bearer', 'expires_in' => $lifetime];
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
        return in_array($operation, self::AUTH_OPERATIONS, true);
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
