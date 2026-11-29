<?php

use App\Models\Authentication\Server;
use App\Services\Authentication\HostedProviderWorkloadAccess;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\ServerInstanceAuthority;
use App\Services\ServerInstanceKey;
use App\Services\ServerLoginService;
use Database\Seeders\AuthenticationProviderSeeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Serializer\CompactSerializer as JwsSerializer;

const HOSTED_PROVIDER_LEASE_URL = '/api/v1/internal/authentication-providers/workload-lease';

beforeEach(function (): void {
    $connection = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    $provider = ProviderVerificationClient::TOTP;
    $this->package = ['provider_id' => $provider, 'version' => '1.4.0', 'sha256' => str_repeat('a', 64)];
    config([
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'test-signer'])->all(),
        'auth.jwt.workload_ttl' => 3600,
        'authentication-providers.hosted_packages' => [$provider => $this->package + ['contract' => ['id' => $provider]]],
        'cache.default' => 'array',
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $connection,
        'database.connections.RestrictionsConnection' => $connection,
    ]);

    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*_table.php')) as $migration) {
            (require $migration)->up();
        }
        (require database_path('migrations/RestrictionsConnection/2026_11_02_184815_add_public_route_prefix_to_shards.php'))->up();
        (require database_path('migrations/RestrictionsConnection/2026_11_29_000003_add_network_delivery_to_shards.php'))->up();
    });
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230610_create_authentication_providers_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
            '2026_11_29_040000_create_hosted_provider_workload_grants.php',
            '2026_11_29_040200_create_hosted_provider_launch_permits.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });

    $this->seed(AuthenticationProviderSeeder::class);
    $this->server = Server::factory()->create(['ShardPublicKey' => 'fixture profile key']);
    $this->instance = 'test-'.strtolower((string) Str::ulid());
    $this->authority = new HostedProviderLaunchTestAuthority($this->server->ShardIdentifier, $this->instance);
    $this->app->instance(ServerInstanceAuthority::class, $this->authority);
    $this->workloads = app(HostedProviderWorkloadAccess::class);
    $this->workloads->register($provider, $this->server->ShardIdentifier, $this->server->getKey());
    $this->approve = fn () => $this->artisan('nova:hosted-provider-workload', [
        'action' => 'approve-launch', 'provider' => $provider,
        '--instance' => $this->instance, '--package-version' => $this->package['version'], '--package-sha256' => $this->package['sha256'],
    ]);
});

test('the exact signed launch JTI activates its permit once and may retry only while its exact lease exists', function (): void {
    ($this->approve)()->assertSuccessful();
    ($this->approve)()->assertFailed();
    [$bearer, $jti] = $this->authority->issue();
    [$differentBearer] = $this->authority->issue();

    $this->withToken($bearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)
        ->assertNoContent()->assertHeader('Cache-Control', 'no-store, private');
    $this->withToken($differentBearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertForbidden();
    $this->withToken($bearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertNoContent();

    $database = DB::connection('AuthConnection');
    expect($database->table('HostedProviderLaunchPermits')->where('InstanceIdentifier', $this->instance)->value('ConsumedTokenIdentifier'))->toBe($jti)
        ->and($database->table('HostedProviderWorkloadLeases')->where('TokenIdentifier', $jti)->value('KeyIdentifier'))->toBe($this->authority->keyId());

    $this->workloads->revokeLease($this->package['provider_id'], $jti);
    $this->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertForbidden();
    expect($database->table('HostedProviderWorkloadLeases')->count())->toBe(0);
});

test('the lease route requires a valid signed workload and a current exact approved package', function (): void {
    ($this->approve)()->assertSuccessful();
    [$bearer] = $this->authority->issue();

    $this->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertUnauthorized();
    $forged = substr($bearer, 0, strrpos($bearer, '.') + 1).'invalid';
    $this->withToken($forged)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertUnauthorized();
    $this->withToken($bearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package + ['key_id' => 'supplied'])->assertUnprocessable();
    $this->postJson(HOSTED_PROVIDER_LEASE_URL, array_replace($this->package, ['version' => '1.5.0']))->assertForbidden();
    $this->postJson(HOSTED_PROVIDER_LEASE_URL, array_replace($this->package, ['sha256' => str_repeat('b', 64)]))->assertForbidden();
    $this->postJson(HOSTED_PROVIDER_LEASE_URL, array_replace($this->package, ['provider_id' => ProviderVerificationClient::PASSWORD]))->assertForbidden();

    $this->authority->active = false;
    $this->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertUnauthorized();
    expect(DB::connection('AuthConnection')->table('HostedProviderWorkloadLeases')->count())->toBe(0);
});

test('a live instance cannot open a lease without a permit and cannot be retroactively approved', function (): void {
    [$bearer] = $this->authority->issue();
    $this->withToken($bearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertForbidden();
    ($this->approve)()->assertFailed();
    expect(DB::connection('AuthConnection')->table('HostedProviderLaunchPermits')->count())->toBe(0);
});

test('the launch approval expires in five minutes without revoking the workload token', function (): void {
    ($this->approve)()->assertSuccessful();
    [$bearer] = $this->authority->issue();
    $this->travel(5)->minutes();

    $this->withToken($bearer)->postJson(HOSTED_PROVIDER_LEASE_URL, $this->package)->assertForbidden();
    expect(DB::connection('AuthConnection')->table('HostedProviderWorkloadLeases')->count())->toBe(0);
});

final class HostedProviderLaunchTestAuthority implements ServerInstanceAuthority
{
    public bool $active = true;

    private const string PEER = '198.51.100.19';

    private string $privateKey;

    private ServerInstanceKey $key;

    public function __construct(private readonly string $shard, private readonly string $instance)
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $privateKey);
        $this->privateKey = $privateKey;
        $this->key = new ServerInstanceKey('kid-'.$instance, openssl_pkey_get_details($key)['key']);
    }

    public function authorizeLogin(string $shardIdentifier, string $instanceId, string $clientIp): ?ServerInstanceKey
    {
        return $clientIp === self::PEER && $this->isActive($shardIdentifier, $instanceId, $this->key->identifier) ? $this->key : null;
    }

    public function isActive(string $shardIdentifier, string $instanceId, string $keyIdentifier): bool
    {
        return $this->active && $shardIdentifier === $this->shard && $instanceId === $this->instance && $keyIdentifier === $this->key->identifier;
    }

    public function keyId(): string
    {
        return $this->key->identifier;
    }

    /** @return array{string, string} */
    public function issue(): array
    {
        $ciphertext = app(ServerLoginService::class)->issue($this->shard, $this->instance, self::PEER);
        $jwe = (new CompactSerializer)->unserialize($ciphertext);
        $decrypter = new JWEDecrypter(new AlgorithmManager([new RSAOAEP256, new A256GCM]));
        expect($decrypter->decryptUsingKey($jwe, JWKFactory::createFromKey($this->privateKey), 0))->toBeTrue();

        $bearer = $jwe->getPayload();
        $claims = json_decode((new JwsSerializer)->unserialize($bearer)->getPayload(), true, flags: JSON_THROW_ON_ERROR);

        return [$bearer, $claims['jti']];
    }
}
