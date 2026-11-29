<?php

namespace App\Services;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Traits\LoginTokenTrait;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\KeyManagement\JWKFactory;
use Throwable;

class ServerLoginService
{
    use LoginTokenTrait;

    public const string IDENTIFIER_PATTERN = '/\A[a-z0-9][a-z0-9._:-]{0,127}\z/';

    public const string SHARD_IDENTIFIER_PATTERN = '/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\z/';

    public function __construct(private readonly ?ServerInstanceAuthority $authority = null) {}

    public function issue(string $shardIdentifier, string $instanceId, string $clientIp): string
    {
        abort_unless(preg_match(self::SHARD_IDENTIFIER_PATTERN, $shardIdentifier) && preg_match(self::IDENTIFIER_PATTERN, $instanceId), 403);
        abort_if($this->authority === null, 503, 'Server instance authority unavailable.');

        $ciphertext = DB::connection('RestrictionsConnection')->transaction(function () use ($shardIdentifier, $instanceId, $clientIp): string {
            $server = $this->findServer($shardIdentifier, lock: true);
            abort_if($server === null || ! $server->bIsActive, 403);

            return DB::connection('AuthConnection')->transaction(fn (): string => $this->issueForServer($server, $shardIdentifier, $instanceId, $clientIp));
        });

        Log::info('Server workload token issued.', ['shard_id' => $shardIdentifier, 'instance_id' => $instanceId]);

        return $ciphertext;
    }

    private function issueForServer(Server $server, string $shardIdentifier, string $instanceId, string $clientIp): string
    {
        $identity = $server->authenticatable()->lockForUpdate()->first();
        abort_if($identity === null, 403);

        try {
            $instanceKey = $this->authority->authorizeLogin($shardIdentifier, $instanceId, $clientIp);
        } catch (Throwable $exception) {
            Log::warning('Server instance authorization unavailable.', ['exception' => $exception::class]);
            abort(503, 'Server instance authority unavailable.');
        }
        abort_if($instanceKey === null || $instanceKey->identifier === '' || strlen($instanceKey->identifier) > 128, 403);

        // A recorded termination cannot be undone by a retry or a delayed authority response.
        $instanceTokens = $identity->issuedTokens()
            ->where('TokenType', IssuedToken::WORKLOAD_TYPE)
            ->where('WorkloadInstanceIdentifier', $instanceId);
        abort_if($instanceTokens->where('TokenState', 'Revoked')->exists(), 403);

        $now = now();
        $lifetime = (int) config('auth.jwt.workload_ttl');
        abort_unless($lifetime > 0 && $lifetime <= 31536000, 503, 'Server token lifetime is invalid.');
        if (($server->InfrastructureBootstrap['service'] ?? null) === 'package-registry') {
            $lifetime = min($lifetime, 300);
        }

        $publicKey = openssl_pkey_get_public($instanceKey->publicKey);
        $keyDetails = $publicKey === false ? false : openssl_pkey_get_details($publicKey);
        abort_unless($keyDetails && $keyDetails['type'] === OPENSSL_KEYTYPE_RSA && $keyDetails['bits'] >= 2048, 403);

        $jti = bin2hex(random_bytes(32));
        $expiresAt = $now->copy()->addSeconds($lifetime);
        $privileges = ServerWorkloadPrivileges::resolve($identity);
        abort_if($privileges['aud'] === [], 403);
        $payload = json_encode([
            'iss' => config('auth.jwt.issuer'),
            'iat' => $now->timestamp,
            'nbf' => $now->timestamp,
            'exp' => $expiresAt->timestamp,
            'jti' => $jti,
            'sub' => ['authenticatable_id:'.$identity->getKey()],
            'token_use' => IssuedToken::WORKLOAD_USE,
            'application_id' => $shardIdentifier,
            'instance_id' => $instanceId,
            'recipient_kid' => $instanceKey->identifier,
            ...$privileges,
        ], JSON_THROW_ON_ERROR);

        $jws = $this->signJwt($payload, config('auth.jwk.kid'), IssuedToken::WORKLOAD_JWT_TYPE);
        $recipient = JWKFactory::createFromKey($keyDetails['key'], additional_values: ['use' => 'enc']);
        $jwe = (new JWEBuilder(new AlgorithmManager([new RSAOAEP256, new A256GCM])))->create()
            ->withPayload($jws)
            ->withSharedProtectedHeader([
                'alg' => 'RSA-OAEP-256',
                'enc' => 'A256GCM',
                'cty' => 'JWT',
                'kid' => $instanceKey->identifier,
            ])
            ->addRecipient($recipient)
            ->build();
        $ciphertext = (new CompactSerializer)->serialize($jwe, 0);

        $identity->issuedTokens()->create([
            'IssuedTokenJTI' => $jti,
            'IssuedRefreshTokenJTI' => null,
            'TokenType' => IssuedToken::WORKLOAD_TYPE,
            'WorkloadInstanceIdentifier' => $instanceId,
            'TokenPayload' => $payload,
            'TokenState' => 'Active',
            'TokenExpiry' => $expiresAt,
            'IssuedAt' => $now,
        ]);

        return $ciphertext;
    }

    /**
     * Call only after the authority authenticates a termination and marks the lifetime inactive.
     */
    public function revokeTerminatedInstance(string $shardIdentifier, string $instanceId): int
    {
        if (! preg_match(self::IDENTIFIER_PATTERN, $instanceId)) {
            return 0;
        }

        return DB::connection('AuthConnection')->transaction(function () use ($shardIdentifier, $instanceId): int {
            $server = $this->findServer($shardIdentifier);
            if ($server === null) {
                return 0;
            }

            // Lock the same AuthConnection record as issuance even when RestrictionsConnection is separate.
            $identity = Authenticatable::withTrashed()->lockForUpdate()->find($server->getKey());
            if ($identity === null) {
                return 0;
            }

            return IssuedToken::query()
                ->where('IssuedToAuthenticatable', $identity->getKey())
                ->where('TokenType', IssuedToken::WORKLOAD_TYPE)
                ->where('WorkloadInstanceIdentifier', $instanceId)
                ->where('TokenState', 'Active')
                ->update(['TokenState' => 'Revoked']);
        });
    }

    private function findServer(string $shardIdentifier, bool $lock = false): ?Server
    {
        $query = Server::query()->where('ShardIdentifier', $shardIdentifier);
        $server = ($lock ? $query->lockForUpdate() : $query)->first();

        return $server?->ShardIdentifier === $shardIdentifier ? $server : null;
    }
}
