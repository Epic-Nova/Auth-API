<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\IssuedToken;
use App\Models\Authorisation\Shard;
use App\Services\ServerWorkloadPrivileges;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use RuntimeException;

final class DeploymentPolicy
{
    public const array ENVIRONMENTS = ['production', 'staging', 'development'];

    public const array DEPLOYMENTS = ['release', 'beta', 'alpha', 'testing'];

    public const string SHARD_PATTERN = '~\A[a-z0-9][a-z0-9._-]{1,95}\z~';

    public const string BYPASS = 'com.epicnova.permissions.deployments.gateway_bypass';

    public static function trustedGateway(Request $request): bool
    {
        $file = config('infrastructure.workload_verifier_token_file');
        $secret = is_string($file) && $file !== '' ? @file_get_contents($file, length: 46) : false;
        $credential = $request->headers->all('X-Infra-Authority');

        return is_string($secret) && preg_match('~\A([A-Za-z0-9_-]{43})(?:\r?\n)?\z~', $secret, $matches) === 1
            && count($credential) === 1 && hash_equals($matches[1], $credential[0]);
    }

    public static function validShard(mixed $shard): bool
    {
        return is_string($shard) && preg_match(self::SHARD_PATTERN, $shard) === 1;
    }

    public static function shardPermission(string $shard): string
    {
        return 'com.epicnova.permissions.shards.'.$shard;
    }

    /** @return list<string> */
    public static function configuredGrants(string $type): array
    {
        return collect(config('infrastructure.gateway_access'))
            ->collapse()->pluck($type)->flatten()
            ->filter(static fn (mixed $id): bool => is_string($id) && $id !== '' && mb_strlen($id) <= 255)
            ->uniqueStrict()->values()->all();
    }

    /**
     * Intersect the signed grants with current membership. Rejecting new privileges until
     * re-authentication also prevents a token exchange from broadening the original token.
     */
    public function grants(array $claims, bool $direct = false): array
    {
        $now = now()->timestamp;
        if (($claims['iss'] ?? null) !== config('auth.jwt.issuer') || ! is_string($claims['jti'] ?? null)
            || isset($claims['grant_type']) || ! $this->acceptsAudience($claims, $direct)
            || ! is_int($claims['iat'] ?? null) || $claims['iat'] > $now
            || ! is_int($claims['nbf'] ?? null) || $claims['nbf'] > $now
            || ! is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || ! is_array($claims['sub'] ?? null) || ! array_is_list($claims['sub'])
            || ! array_all($claims['sub'], static fn (mixed $value): bool => is_string($value))) {
            throw new RuntimeException('Invalid deployment credential.');
        }

        $accountId = $this->subject($claims['sub'], 'account_id:');
        if ($accountId === null || $this->subject($claims['sub'], 'authenticatable_id:') !== $accountId) {
            throw new RuntimeException('An account credential is required.');
        }

        $portal = ($claims['token_use'] ?? null) === PortalAccountAccess::USE;
        $parent = $claims['parent_jti'] ?? $claims['jti'];
        $registered = is_string($parent) && IssuedToken::query()->whereKey($parent)
            ->where('TokenState', 'Active')->where('TokenType', 'Access')->where('TokenExpiry', '>', now())
            ->where('IssuedToAuthenticatable', $accountId)
            ->when(! $direct && ! $portal, fn ($query) => $query->whereNotNull('IssuedRefreshTokenJTI'))->exists();
        if ($portal && $registered) {
            // PortalAccountAccess has already rechecked the client, profile, account and current grants.
            return array_intersect_key($claims, array_flip(['aud', 'Scopes', 'Roles', 'Permissions', 'token_use']));
        }
        $account = $registered ? Account::query()->whereNull('ClosedAt')
            ->withWhereHas('authenticatable', fn ($identity) => $identity->where('AuthenticatableType', 'Account'))
            ->find($accountId) : null;
        if ($account === null) {
            throw new RuntimeException('Deployment session is inactive.');
        }

        $current = ServerWorkloadPrivileges::resolve($account->authenticatable);
        foreach ($current as $key => $values) {
            $signed = $claims[$key] ?? [];
            if (! is_array($signed) || ! array_is_list($signed) || ! array_all($signed, static fn (mixed $value): bool => is_string($value))) {
                throw new RuntimeException('Invalid deployment grants.');
            }
            $current[$key] = array_values(array_intersect($values, $signed));
        }

        return $current;
    }

    public function permitsShard(array $grants, string $shard): bool
    {
        if (! self::validShard($shard)) {
            return false;
        }
        if (($grants['token_use'] ?? null) === PortalAccountAccess::USE) {
            // A Portal scope authorizes no server by itself. Explicit grants select the destination only.
            return in_array(self::shardPermission($shard), $grants['Permissions'], true)
                && Shard::query()->where('bIsActive', true)->where('bApplicationProgrammingInterface', true)
                    ->whereKey($shard)->value('ShardIdentifier') === $shard;
        }

        return in_array($shard, $grants['aud'], true);
    }

    public function permits(array $grants, string $environment, string $deployment): bool
    {
        if (! in_array('com.epicnova.permissions.environments.'.$environment, $grants['Permissions'], true)
            || ! in_array('com.epicnova.permissions.deployments.'.$deployment, $grants['Permissions'], true)) {
            return false;
        }

        return $this->policyAllows($grants, $environment, $deployment);
    }

    /** Portal navigation only. Never grant a workload scope, instance bypass or operator ticket. */
    public function permitsPortalNetwork(array $grants, string $environment, string $deployment, string $shard): bool
    {
        return ($grants['token_use'] ?? null) === PortalAccountAccess::USE
            && in_array(\App\Services\NetworkApplicationOwnership::ROLE, $grants['Roles'], true)
            && self::validShard($shard) && $shard === config('infrastructure.auth_shard_identifier')
            && Shard::query()->where('bIsActive', true)->where('bApplicationProgrammingInterface', true)->whereKey($shard)->exists()
            && $this->policyAllows($grants, $environment, $deployment);
    }

    private function policyAllows(array $grants, string $environment, string $deployment): bool
    {
        if (! in_array($environment, self::ENVIRONMENTS, true) || ! in_array($deployment, self::DEPLOYMENTS, true)) {
            return false;
        }

        foreach (['environment' => $environment, 'deployment' => $deployment] as $kind => $name) {
            foreach (['Roles', 'Permissions'] as $key) {
                $required = config("infrastructure.gateway_access.$kind.$name.$key");
                if (! is_array($required) || ! array_is_list($required)
                    || ! array_all($required, static fn (mixed $grant): bool => is_string($grant)
                        && $grant !== '' && in_array($grant, $grants[$key], true))) {
                    return false;
                }
            }
        }

        return true;
    }

    private function acceptsAudience(array $claims, bool $direct): bool
    {
        $audience = $claims['aud'] ?? null;
        if (! is_array($audience) || ! array_is_list($audience)) {
            return false;
        }
        if (($claims['token_use'] ?? null) === PortalAccountAccess::USE) {
            return $audience === [PortalAccountAccess::AUDIENCE];
        }

        if (! $direct) {
            return ! isset($claims['client_id']) && (! isset($claims['token_use'])
                || $claims['token_use'] === DeploymentTokenAccess::USE);
        }

        return ! isset($claims['token_use'])
            && (in_array('com.epicnova.shard.core', $audience, true) || in_array('com.epicnova.gateway', $audience, true));
    }

    private function subject(array $subjects, string $prefix): ?string
    {
        $matching = array_values(array_filter($subjects, static fn (mixed $subject): bool => is_string($subject)
            && str_starts_with($subject, $prefix)));
        $identifier = count($matching) === 1 ? substr($matching[0], strlen($prefix)) : null;

        return $identifier !== null && Str::isUuid($identifier) ? $identifier : null;
    }
}
