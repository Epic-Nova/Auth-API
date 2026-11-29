<?php

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\KeyForgeInstanceAuthority;
use App\Services\ServerWorkloadPrivileges;
use GuzzleHttp\Psr7\StreamDecoratorTrait;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Psr\Http\Message\StreamInterface;

beforeEach(function () {
    $this->temporaryCredentialFile = tempnam(sys_get_temp_dir(), 'infra-auth-test-');
    file_put_contents($this->temporaryCredentialFile, str_repeat('a', 48));
});

afterEach(function () {
    unlink($this->temporaryCredentialFile);
});

test('the authority forwards only the required authenticated request fields', function () {
    Http::preventStrayRequests();
    Http::fake([
        'http://keyforge:8070/v1/authority/authorize' => Http::response([
            'key_id' => 'instance-key',
            'public_key' => '-----BEGIN PUBLIC KEY-----'."\n".'encoded test key',
        ]),
        'http://keyforge:8070/v1/authority/active' => Http::response(['active' => false]),
    ]);

    $authority = new KeyForgeInstanceAuthority('http://keyforge:8070', $this->temporaryCredentialFile, true);

    expect($authority->authorizeLogin('infra.auth-api', 'workload-1', '192.0.2.2')?->identifier)->toBe('instance-key')
        ->and($authority->isActive('infra.auth-api', 'workload-1', 'instance-key'))->toBeFalse();

    Http::assertSent(fn (Request $request): bool => $request->url() === 'http://keyforge:8070/v1/authority/authorize'
        && $request->hasHeader('Authorization', 'Bearer '.str_repeat('a', 48))
        && $request->data() === ['shard_id' => 'infra.auth-api', 'instance_id' => 'workload-1', 'peer_ip' => '192.0.2.2']);
    Http::assertSent(fn (Request $request): bool => $request->url() === 'http://keyforge:8070/v1/authority/active'
        && $request->data() === ['shard_id' => 'infra.auth-api', 'instance_id' => 'workload-1', 'key_id' => 'instance-key']);
});

test('the authority distinguishes authorization denial from unavailable or malformed responses', function () {
    Http::fake([
        'https://authority.example/v1/authority/authorize' => Http::sequence()
            ->push(status: 404)
            ->push(status: 401)
            ->push(str_repeat('x', 16_385)),
        'https://authority.example/v1/authority/active' => Http::response(['active' => 'true']),
    ]);

    $authority = new KeyForgeInstanceAuthority('https://authority.example', $this->temporaryCredentialFile);

    expect($authority->authorizeLogin('infra.auth-api', 'workload-1', '192.0.2.2'))->toBeNull()
        ->and(fn () => $authority->authorizeLogin('infra.auth-api', 'workload-1', '192.0.2.2'))->toThrow(RuntimeException::class)
        ->and(fn () => $authority->authorizeLogin('infra.auth-api', 'workload-1', '192.0.2.2'))->toThrow(RuntimeException::class)
        ->and(fn () => $authority->isActive('infra.auth-api', 'workload-1', 'instance-key'))->toThrow(RuntimeException::class);
});

test('the authority accepts an empty final read only when the stream reached EOF', function (bool $eofOnEmpty) {
    $body = new class(Utils::streamFor('{"active":true}'), $eofOnEmpty) implements StreamInterface
    {
        use StreamDecoratorTrait;

        public int $emptyReads = 0;

        public function __construct(private StreamInterface $stream, private readonly bool $eofOnEmpty) {}

        public function eof(): bool
        {
            return $this->eofOnEmpty && $this->emptyReads > 0;
        }

        public function read(int $length): string
        {
            $chunk = $this->stream->read($length);
            if ($chunk === '') {
                $this->emptyReads++;
            }

            return $chunk;
        }
    };
    Http::fake(['https://authority.example/v1/authority/active' => Http::response($body)]);

    $authority = new KeyForgeInstanceAuthority('https://authority.example', $this->temporaryCredentialFile);
    $isActive = fn (): bool => $authority->isActive('infra.auth-api', 'workload-1', 'instance-key');
    if ($eofOnEmpty) {
        expect($isActive())->toBeTrue();
    } else {
        expect($isActive)->toThrow(RuntimeException::class, 'The instance authority response exceeded its bounds.');
    }

    expect($body->emptyReads)->toBe(1);
})->with([
    'at EOF' => true,
    'without EOF' => false,
]);

test('the authority never sends credentials to non-allowlisted HTTP endpoints', function () {
    Http::fake();
    $authority = new KeyForgeInstanceAuthority('http://outside.example', $this->temporaryCredentialFile, true);

    expect(fn () => $authority->authorizeLogin('infra.auth-api', 'workload-1', '192.0.2.2'))->toThrow(RuntimeException::class);
    Http::assertNothingSent();
});

test('the infrastructure seed is rerunnable and grants only the configured Auth API audience', function () {
    $identityUuid = (string) Str::uuid();
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'infrastructure.auth_shard_identifier' => 'infra.auth-api',
        'infrastructure.auth_identity_uuid' => $identityUuid,
        'infrastructure.auth_profile_key_file' => $this->temporaryCredentialFile,
    ]);

    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    file_put_contents($this->temporaryCredentialFile, openssl_pkey_get_details($key)['key']);

    (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();
    DB::setDefaultConnection('RestrictionsConnection');
    foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*_table.php')) as $migration) {
        (require $migration)->up();
    }
    (require database_path('migrations/RestrictionsConnection/2026_11_02_184815_add_public_route_prefix_to_shards.php'))->up();
    (require database_path('migrations/RestrictionsConnection/2026_11_29_000003_add_network_delivery_to_shards.php'))->up();
    DB::setDefaultConnection('AuthConnection');

    $this->artisan('infra:seed-auth')->assertSuccessful();
    $this->artisan('infra:seed-auth')->assertSuccessful();

    $identity = Authenticatable::query()->sole();
    $shard = Shard::query()->sole();
    $privileges = ServerWorkloadPrivileges::resolve($identity);

    expect($identity->getKey())->toBe($identityUuid)
        ->and($identity->AuthenticatableType)->toBe('Application')
        ->and($shard->ServerAuthenticatableIdentifier)->toBe($identityUuid)
        ->and($shard->publicRoutePrefix())->toBe('auth')
        ->and($shard->InfrastructureVpnAccess)->toBe(ShardVpnAccess::PrivateNetwork)
        ->and($shard->bInfrastructureRabbitPublicInbox)->toBeTrue()
        ->and($shard->bInfrastructureRabbitPrivateQueue)->toBeFalse()
        ->and($shard->isFillable('InfrastructureRegistryLocator'))->toBeFalse()
        ->and($shard->isFillable('InfrastructureVpnAccess'))->toBeFalse()
        ->and($shard->toArray())->not->toHaveKey('InfrastructureBootstrap')
        ->and($shard->toArray())->not->toHaveKey('bInfrastructureRabbitPrivateQueue')
        ->and($privileges['aud'])->toBe(['infra.auth-api'])
        ->and($privileges['Scopes'])->toBe([])
        ->and($privileges['Permissions'])->toBe([]);

    $shard->forceFill([
        'InfrastructureVpnAccess' => ShardVpnAccess::BothNetworks,
        'bInfrastructureRabbitPublicInbox' => false,
        'bInfrastructureRabbitPrivateQueue' => true,
    ])->save();
    $this->artisan('infra:seed-auth')->assertSuccessful();
    $shard->refresh();

    expect($shard->InfrastructureVpnAccess)->toBe(ShardVpnAccess::BothNetworks)
        ->and($shard->bInfrastructureRabbitPublicInbox)->toBeFalse()
        ->and($shard->bInfrastructureRabbitPrivateQueue)->toBeTrue();
});
