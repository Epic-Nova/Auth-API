<?php

namespace App\Services\Authentication;

use App\Models\Authentication\IssuedToken;
use App\Services\BearerTokenService;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Str;
use RuntimeException;
use Throwable;

final class DeploymentTokenAccess
{
    use IssuedTokenTrait;
    use LoginTokenTrait;

    public const string USE = 'deployment_access';

    public const string JWT_TYPE = 'deployment+jwt';

    private const int MAX_TTL = 300;

    private const int MAX_LENGTH = 7793;

    public function __construct(private DeploymentPolicy $policy) {}

    public static function isBound(array $claims): bool
    {
        return isset($claims['parent_jti']) && in_array($claims['token_use'] ?? null, [self::USE, PortalAccountAccess::USE], true);
    }

    public function authenticate(Request $request, BearerTokenService $tokens): array
    {
        $headers = $request->headers->all('Authorization');
        if (count($headers) !== 1 || strlen($headers[0]) > self::MAX_LENGTH + 7
            || preg_match('/\ABearer ([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2})\z/i', $headers[0], $matches) !== 1) {
            throw new RuntimeException('An account bearer token is required.');
        }

        return $tokens->resolvePayloadFromBearer($matches[1]);
    }

    /** @return array{token_type: string, access_token: string, expires_in: int} */
    public function issue(array $parent, string $environment, string $deployment, string $shard, bool $minimize, ?string $network = null): array
    {
        $portal = ($parent['token_use'] ?? null) === PortalAccountAccess::USE;
        if ((! $portal && isset($parent['token_use'])) || isset($parent['parent_jti'])) {
            throw new RuntimeException('Only account sessions can be exchanged.');
        }
        if ($network !== null && (! $portal || ! $minimize || ! preg_match('~\A[a-z][a-z0-9-]{0,46}\z~', $network))) {
            throw new RuntimeException('Only a minimized portal grant can enter a network.', 403);
        }
        $grants = $this->policy->grants($parent);
        if (! ($network !== null && $this->policy->permitsPortalNetwork($grants, $environment, $deployment, $shard))
            && (! $this->policy->permitsShard($grants, $shard) || ! $this->policy->permits($grants, $environment, $deployment))) {
            throw new RuntimeException('Deployment access denied.', 403);
        }

        $now = now()->timestamp;
        $ttl = min(self::MAX_TTL, $parent['exp'] - $now);
        if ($ttl < 1) {
            throw new RuntimeException('Session expired.');
        }
        $id = (string) Str::uuid();
        $account = Str::after(array_find($parent['sub'], fn (string $subject): bool => str_starts_with($subject, 'account_id:')), 'account_id:');
        $claims = [
            'iat' => $now, 'nbf' => $now, 'exp' => $now + $ttl,
            'iss' => config('auth.jwt.issuer'), 'sub' => $parent['sub'],
            'jti' => $id, 'parent_jti' => $parent['jti'], 'token_use' => $portal ? PortalAccountAccess::USE : self::USE,
        ];
        $context = [
            'Environment' => $environment, 'Deployment' => $deployment, 'Shard' => $shard,
            'aud' => $portal ? $parent['aud'] : [$shard],
        ] + array_intersect_key($parent, array_flip(['CurrentProfile', 'client_id'])) + $grants;
        if ($network !== null) {
            $context['Network'] = $network;
        }
        $record = $account;
        if ($minimize) {
            $record = json_encode(['jti' => $id, 'account' => $account, 'context' => $context], JSON_THROW_ON_ERROR);
            $claims['context_sha256'] = hash('sha256', $record);
        } else {
            $claims += $context;
        }

        $payload = json_encode($claims, JSON_THROW_ON_ERROR);
        $signed = $this->signJwt($payload, config('auth.jwk.kid'), self::JWT_TYPE);
        if (strlen($signed) > self::MAX_LENGTH) {
            throw new RuntimeException('A minimized token is required.', 422);
        }

        try {
            if (! Redis::connection('cache')->setex('gateway:token:'.$id, $ttl, $record)) {
                throw new RuntimeException('Tracking write failed.');
            }
        } catch (Throwable $exception) {
            throw new RuntimeException('Token tracking unavailable.', 503, $exception);
        }
        // A Redis record alone never authorizes a request. Revocation lives in IssuedTokens.
        $this->ConstructIssuedToken($id, null, $payload);

        return ['token_type' => 'Bearer', 'access_token' => $signed, 'expires_in' => $ttl];
    }

    public function verify(array $claims, IssuedToken $issued): array
    {
        if (! self::isBound($claims) || $issued->TokenType !== 'Access'
            || $issued->IssuedRefreshTokenJTI !== null || ! is_string($claims['parent_jti'] ?? null)
            || ! is_array($claims['sub'] ?? null) || ! in_array('account_id:'.$issued->IssuedToAuthenticatable, $claims['sub'], true)
            || ! is_int($claims['iat'] ?? null) || ($claims['exp'] ?? null) !== $issued->TokenExpiry->timestamp
            || $claims['exp'] - $claims['iat'] > self::MAX_TTL) {
            throw new RuntimeException('Invalid deployment credential.');
        }
        if (isset($claims['context_sha256'])) {
            try {
                $record = Redis::connection('cache')->get('gateway:token:'.$issued->getKey());
            } catch (Throwable $exception) {
                throw new RuntimeException('Token context unavailable.', 503, $exception);
            }
            // Validate the signed digest before interpreting any data from Redis.
            if (! is_string($record) || ! is_string($claims['context_sha256']) || ! hash_equals($claims['context_sha256'], hash('sha256', $record))) {
                throw new RuntimeException('Deployment context missing or changed.');
            }
            $claims += json_decode($record, true, 8, JSON_THROW_ON_ERROR)['context'];
        }
        if (! is_string($claims['Environment'] ?? null) || ! is_string($claims['Deployment'] ?? null)
            || ! is_string($claims['Shard'] ?? null)) {
            throw new RuntimeException('Invalid deployment target.');
        }
        if ($claims['token_use'] === PortalAccountAccess::USE) {
            $claims = app(PortalAccountAccess::class)->verify($claims, $issued);
        }
        $grants = $this->policy->grants($claims);
        if (! (isset($claims['Network']) && $this->policy->permitsPortalNetwork($grants, $claims['Environment'], $claims['Deployment'], $claims['Shard']))
            && (! $this->policy->permitsShard($grants, $claims['Shard'])
                || ! $this->policy->permits($grants, $claims['Environment'], $claims['Deployment']))) {
            throw new RuntimeException('Deployment access denied.', 403);
        }

        return $grants + $claims;
    }
}
