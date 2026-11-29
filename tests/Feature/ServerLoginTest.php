<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\BearerTokenService;
use App\Services\ServerInstanceAuthority;
use App\Services\ServerInstanceKey;
use App\Services\ServerLoginService;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\KeyManagement\JWKFactory;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    $connection = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $connection,
        'database.connections.RestrictionsConnection' => $connection,
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'test-signer'])->all(),
    ]);

    foreach (['230606_create_authenticatable', '230621_create_issued_tokens'] as $migration) {
        (require database_path('migrations/AuthConnection/2026_05_18_'.$migration.'_table.php'))->up();
    }

    DB::setDefaultConnection('RestrictionsConnection');
    foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*.php')) as $migration) {
        (require $migration)->up();
    }
    (require database_path('migrations/RestrictionsConnection/2026_11_02_184815_add_public_route_prefix_to_shards.php'))->up();
    (require database_path('migrations/RestrictionsConnection/2026_11_29_000003_add_network_delivery_to_shards.php'))->up();
    DB::setDefaultConnection('AuthConnection');
});

test('server login is an explicit post and fails closed without an authority', function () {
    $login = ['application_id' => 'example-app', 'instance_id' => 'instance-1'];

    $this->getJson('/api/v1')->assertOk()->assertJsonPath('features', []);
    $this->getJson('/api/v1/server-login')->assertMethodNotAllowed();
    $this->postJson('/api/v1/server-login/store', $login)->assertNotFound();
    $this->postJson('/api/v1/server-login', $login + ['public_key' => 'caller-key'])->assertUnprocessable();
    $this->postJson('/api/v1/server-login', $login)->assertServiceUnavailable();

    expect(IssuedToken::query()->count())->toBe(0);
});

test('verified workloads get an encrypted PS512 token without refresh credentials', function () {
    [$server, $privateKey, $audience, $instanceKey] = registeredServerForLogin();
    foreach ([
        'shard.inherited' => ['bEnableParentShardInheritance' => true],
        'shard.opt-out' => ['bEnableParentShardInheritance' => false],
        'shard.inactive' => ['bIsActive' => false],
        'shard.non-api' => ['bApplicationProgrammingInterface' => false],
    ] as $id => $flags) {
        Shard::query()->create($flags + [
            'ShardIdentifier' => $id,
            'ParentShardIdentifier' => $audience,
            'ShardPublicKey' => 'test profile public key',
        ]);
    }
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->once()->with($server->ShardIdentifier, 'instance-1', '198.51.100.7')->andReturn($instanceKey);
    $authority->shouldReceive('isActive')->once()->with($server->ShardIdentifier, 'instance-1', $instanceKey->identifier)->andReturnTrue();
    $this->app->instance(ServerInstanceAuthority::class, $authority);

    $response = $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])
        ->postJson('/api/v1/server-login', ['application_id' => $server->ShardIdentifier, 'instance_id' => 'instance-1'])
        ->assertOk()->assertHeader('Content-Type', 'application/jose');

    $jws = decryptServerLogin($response->getContent(), $privateKey);
    $bearer = app(BearerTokenService::class);
    $claims = $bearer->resolvePayloadFromBearer($jws, $audience);
    $token = IssuedToken::query()->sole();

    expect($claims['instance_id'])->toBe('instance-1')
        ->and($claims['application_id'])->toBe($server->ShardIdentifier)
        ->and($claims['recipient_kid'])->toBe($instanceKey->identifier)
        ->and($claims['aud'])->toBe(['shard.inherited', $audience])
        ->and($claims['Roles'])->toContain('role.workload')
        ->and($claims['Scopes'])->toContain('scope.workload')
        ->and($claims['exp'] - $claims['iat'])->toBe(2592000)
        ->and($claims['jti'])->toMatch('/^[a-f0-9]{64}$/')
        ->and($token->IssuedRefreshTokenJTI)->toBeNull()
        ->and($token->WorkloadInstanceIdentifier)->toBe('instance-1')
        ->and($token->IssuedToAuthenticatable)->toBe($server->getKey());

    expect(fn () => $bearer->resolvePayloadFromBearer($jws))->toThrow(RuntimeException::class);
    expect(fn () => $bearer->resolvePayloadFromBearer($jws, 'unrelated-audience'))->toThrow(RuntimeException::class);
    $this->withToken($jws)->postJson('/api/v1/authentication/refresh')->assertUnauthorized();
});

test('workloads can read only their own allowlisted profile over an authenticated get', function () {
    $server = Server::factory()->create([
        'ShardIdentifier' => 'infra.auth-api',
        'ShardPublicKey' => 'profile public key',
        'PublicRoutePrefix' => 'auth',
        'InfrastructureVpnAccess' => ShardVpnAccess::PrivateNetwork,
        'bInfrastructureRabbitPublicInbox' => true,
        'InfrastructureVpnMemberships' => ['corp-vpn', ['secret' => 'hidden'], 'invalid membership'],
        'InfrastructureRegistryLocator' => 'http://registry:8080/packages',
        'InfrastructureScaling' => [
            'enabled' => true,
            'min_replicas' => 1,
            'cpu_millicores' => ['minimum' => 250, 'maximum' => 750, 'step' => 200, 'secret' => 'hidden'],
            'token' => 'hidden',
        ],
        'InfrastructureBootstrap' => ['service' => 'auth-api', 'channel' => 'development', 'password' => 'hidden'],
    ]);
    $shard = $server->ShardIdentifier;
    $route = '/api/v1/server-login/profile/'.$shard;
    $claims = [
        'token_use' => IssuedToken::WORKLOAD_USE,
        'application_id' => $shard,
        'sub' => ['authenticatable_id:'.$server->getKey()],
    ];
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with(null, $shard)->andThrow(new RuntimeException('Missing token'));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('foreign', $shard)->andReturn(array_replace($claims, ['application_id' => 'infra.foreign']));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('account', $shard)->andReturn(array_replace($claims, ['token_use' => 'access']));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('own', $shard)->andReturn($claims);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('own', 'infra.unknown')
        ->andReturn(array_replace($claims, ['application_id' => 'infra.unknown']));

    $this->getJson($route)->assertUnauthorized();
    $this->withToken('foreign')->getJson($route)->assertForbidden();
    $this->withToken('account')->getJson($route)->assertForbidden();
    $this->withToken('own')->postJson($route)->assertMethodNotAllowed();
    $this->getJson('/api/v1/server-login/profile/infra.unknown')->assertForbidden();

    $response = $this->getJson($route)->assertOk()->assertExactJson([
        'shard_id' => $shard,
        'route_prefix' => 'auth',
        'vpn_access' => 'private',
        'vpn_memberships' => ['corp-vpn'],
        'rabbitmq' => [
            'public_exchange' => 'celestia.public',
            'public_routing_key' => 'celestia.public.infra.auth-api',
            'private_exchange' => null,
            'private_queue' => null,
        ],
        'package_registry' => 'http://registry:8080/packages',
        'scaling' => [
            'enabled' => true,
            'min_replicas' => 1,
            'cpu_millicores' => ['minimum' => 250, 'maximum' => 750, 'step' => 200],
        ],
        'bootstrap' => ['service' => 'auth-api', 'channel' => 'development'],
    ]);
    expect($response->headers->hasCacheControlDirective('no-store'))->toBeTrue();

    $server->forceFill([
        'InfrastructureRegistryLocator' => 'https://registry.example/packages?token=hidden',
        'bInfrastructureRabbitPublicInbox' => false,
        'bInfrastructureRabbitPrivateQueue' => true,
    ])->save();
    $this->getJson($route)->assertOk()
        ->assertJsonPath('package_registry', null)
        ->assertJsonPath('rabbitmq.public_routing_key', null)
        ->assertJsonPath('rabbitmq.private_exchange', 'celestia.private')
        ->assertJsonPath('rabbitmq.private_queue', 'celestia.private.infra.auth-api');

    $server->forceFill(['bIsActive' => false])->save();
    $this->getJson($route)->assertForbidden();
});

test('infrastructure access needs a service credential, a signed scope and a current Shard grant', function () {
    $server = Server::factory()->create([
        'InfrastructureBootstrap' => ['service' => 'auth-api', 'access' => [
            'gateway' => ['config.read'],
            'kvs' => ['read' => ['app.']],
        ]],
    ]);
    $shard = $server->ShardIdentifier;
    $route = '/api/v1/internal/workload/verify';
    $request = ['shard_id' => $shard, 'capability' => 'keyforge.kvs.read', 'key' => 'app.settings'];
    $claims = [
        'token_use' => IssuedToken::WORKLOAD_USE,
        'application_id' => $shard,
        'sub' => ['authenticatable_id:'.$server->getKey()],
        'Scopes' => ['keyforge.kvs.read', 'gateway.config.read'],
    ];

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('valid', $shard)->andReturn($claims);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('without-scope', $shard)
        ->andReturn(array_replace($claims, ['Scopes' => []]));

    $credentialFile = tempnam(sys_get_temp_dir(), 'infra-verifier-');
    $credential = str_repeat('b', 43);
    file_put_contents($credentialFile, $credential);
    config(['infrastructure.workload_verifier_token_file' => $credentialFile]);
    try {
        $this->withToken('valid')->postJson($route, $request)->assertForbidden();
        $this->withHeader('X-Infra-Authority', $credential);
        $this->postJson($route, $request)->assertOk()->assertExactJson([
            'allowed' => true,
            'token_allowed' => true,
            'profile_allowed' => true,
        ]);
        $this->postJson($route, ['shard_id' => $shard, 'capability' => 'gateway.config.read'])->assertOk();
        $this->withToken('without-scope')->postJson($route, $request)->assertForbidden()
            ->assertJsonPath('token_allowed', false)->assertJsonPath('profile_allowed', true);
        $this->withToken('valid')->postJson($route, array_replace($request, ['key' => 'app-other.settings']))->assertForbidden()
            ->assertJsonPath('token_allowed', true)->assertJsonPath('profile_allowed', false);

        $server->forceFill(['InfrastructureBootstrap' => ['service' => 'auth-api', 'access' => []]])->save();
        $this->postJson($route, $request)->assertForbidden()->assertJsonPath('profile_allowed', false);
    } finally {
        unlink($credentialFile);
    }
});

test('storage access binds signed scopes to the current Shard Application and granted active Account', function () {
    (require database_path('migrations/AuthConnection/2026_05_18_230608_create_accounts_table.php'))->up();
    $activeAccount = function (): Account {
        $identity = Authenticatable::query()->create(['AuthenticatableIdentifier' => (string) Str::uuid(), 'AuthenticatableType' => 'Account']);

        return Account::query()->create(['AccountIdentifier' => $identity->getKey(), 'Region' => 'Europe']);
    };
    $account = $activeAccount();
    $other = $activeAccount();
    [$server, $privateKey, , $instanceKey] = registeredServerForLogin();
    $shard = $server->ShardIdentifier;
    $server->forceFill(['InfrastructureBootstrap' => ['access' => ['storage' => [
        'objects.read' => [$account->getKey()],
        'objects.write' => [$account->getKey()],
        'spds.grant' => [$account->getKey()],
    ]]]])->save();
    $role = Role::query()->findOrFail('role.workload');
    foreach (['storage.objects.read', 'storage.spds.grant'] as $scope) {
        Scope::query()->create(['ScopeIdentifier' => $scope, 'ScopeShard' => $shard]);
        $role->scopes()->attach($scope, ['RoleScopeReferenceIdentifier' => (string) Str::ulid()]);
    }
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->once()->andReturn($instanceKey);
    $authority->shouldReceive('isActive')->andReturnTrue();
    $this->app->instance(ServerInstanceAuthority::class, $authority);
    $token = decryptServerLogin(app(ServerLoginService::class)->issue($shard, 'instance-1', '198.51.100.7'), $privateKey);

    $credentialFile = tempnam(sys_get_temp_dir(), 'infra-storage-verifier-');
    $credential = str_repeat('u', 43);
    file_put_contents($credentialFile, $credential);
    config(['infrastructure.workload_verifier_token_file' => $credentialFile]);
    $path = '/api/v1/internal/workload/verify';
    $request = [
        'shard_id' => $shard, 'capability' => 'storage.objects.read',
        'application_id' => $server->getKey(), 'account_id' => $account->getKey(),
    ];
    try {
        $this->withToken($token)->postJson($path, $request)->assertForbidden();
        $this->withHeader('X-Infra-Authority', $credential)->postJson($path, $request)->assertOk()
            ->assertExactJson(['allowed' => true, 'token_allowed' => true, 'profile_allowed' => true]);
        $this->postJson($path, array_replace($request, ['capability' => 'storage.spds.grant']))->assertOk();
        $this->postJson($path, array_replace($request, ['capability' => 'storage.objects.write']))->assertForbidden()
            ->assertJsonPath('token_allowed', false)->assertJsonPath('profile_allowed', true);
        $this->postJson($path, array_replace($request, ['application_id' => (string) Str::uuid()]))->assertForbidden()
            ->assertJsonPath('profile_allowed', false);
        $this->postJson($path, array_replace($request, ['account_id' => $other->getKey()]))->assertForbidden()
            ->assertJsonPath('profile_allowed', false);
        $this->postJson($path, $request + ['key' => 'extra.field'])->assertUnprocessable()->assertJsonValidationErrors('request');
        $this->postJson($path, array_diff_key($request, ['account_id' => true]))->assertUnprocessable()->assertJsonValidationErrors('account_id');
        $account->update(['ClosedAt' => now()]);
        $this->postJson($path, $request)->assertForbidden()->assertJsonPath('profile_allowed', false);
    } finally {
        unlink($credentialFile);
    }
});

test('the login rejects an unverified source or unusable registration', function (string $scenario) {
    [$server] = registeredServerForLogin();
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $this->app->instance(ServerInstanceAuthority::class, $authority);
    $status = 403;
    switch ($scenario) {
        case 'wrong source':
            $authority->shouldReceive('authorizeLogin')->once()->with($server->ShardIdentifier, 'instance-1', '198.51.100.8')->andReturnNull();
            break;
        case 'authority unavailable':
            $authority->shouldReceive('authorizeLogin')->once()->andThrow(new RuntimeException('unavailable'));
            $status = 503;
            break;
        case 'bad public key':
            $authority->shouldReceive('authorizeLogin')->once()->andReturn(new ServerInstanceKey('invalid-instance-key', 'invalid key'));
            break;
        case 'disabled registration':
            $server->forceFill(['bIsActive' => false])->save();
            $authority->shouldNotReceive('authorizeLogin');
            break;
        case 'account registration':
            $server->authenticatable->update(['AuthenticatableType' => 'Account']);
            $authority->shouldNotReceive('authorizeLogin');
            break;
    }

    $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.8'])
        ->postJson('/api/v1/server-login', ['application_id' => $server->ShardIdentifier, 'instance_id' => 'instance-1'], ['X-Forwarded-For' => '198.51.100.7'])
        ->assertStatus($status);
    expect(IssuedToken::query()->count())->toBe(0);
})->with(['wrong source', 'authority unavailable', 'bad public key', 'disabled registration', 'account registration']);

test('termination revokes only the selected instance and online validation rejects an inactive instance', function () {
    [$server, $privateKey, $audience, $firstKey] = registeredServerForLogin();
    [$secondPrivateKey, $secondKey] = newServerLoginKey('key-instance-2');
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->times(3)->with($server->ShardIdentifier, 'instance-1', '198.51.100.7')->andReturn($firstKey);
    $authority->shouldReceive('authorizeLogin')->once()->with($server->ShardIdentifier, 'instance-2', '198.51.100.7')->andReturn($secondKey);
    $authority->shouldReceive('isActive')->once()->with($server->ShardIdentifier, 'instance-2', $secondKey->identifier)->andReturnFalse();
    $this->app->instance(ServerInstanceAuthority::class, $authority);
    $login = app(ServerLoginService::class);

    $first = decryptServerLogin($login->issue($server->ShardIdentifier, 'instance-1', '198.51.100.7'), $privateKey);
    $login->issue($server->ShardIdentifier, 'instance-1', '198.51.100.7');
    $secondCiphertext = $login->issue($server->ShardIdentifier, 'instance-2', '198.51.100.7');
    $second = decryptServerLogin($secondCiphertext, $secondPrivateKey);
    $jwe = (new CompactSerializer)->unserialize($secondCiphertext);
    $decrypter = new JWEDecrypter(new AlgorithmManager([new RSAOAEP256, new A256GCM]));
    expect($decrypter->decryptUsingKey($jwe, JWKFactory::createFromKey($privateKey), 0))->toBeFalse();

    expect($login->revokeTerminatedInstance($server->ShardIdentifier, 'instance-1'))->toBe(2)
        ->and($login->revokeTerminatedInstance($server->ShardIdentifier, 'instance-1'))->toBe(0)
        ->and(IssuedToken::query()->where('TokenState', 'Active')->sole()->WorkloadInstanceIdentifier)->toBe('instance-2');

    $bearer = app(BearerTokenService::class);
    expect(fn () => $bearer->resolvePayloadFromBearer($first, $audience))->toThrow(RuntimeException::class, 'Issued token is not active.');
    expect(fn () => $bearer->resolvePayloadFromBearer($second, $audience))->toThrow(RuntimeException::class, 'Workload instance is no longer active.');
    expect(fn () => $login->issue($server->ShardIdentifier, 'instance-1', '198.51.100.7'))->toThrow(HttpException::class);
});

test('existing session issuance keeps its refresh token and access registry entry', function () {
    $identity = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Account',
    ]);
    $issuer = new class
    {
        use IssuedTokenTrait, LoginTokenTrait;
    };
    $pair = $issuer->generateTokenPair(['session-audience'], [], [], [], ['authenticatable_id:'.$identity->getKey()], 3600);
    $token = IssuedToken::query()->sole();

    expect($token->IssuedRefreshTokenJTI)->toBe($pair['refresh_token_jti'])
        ->and($token->isWorkload())->toBeFalse()
        ->and(app(BearerTokenService::class)->resolvePayloadFromBearer($pair['access_token'])['jti'])->toBe($pair['access_token_jti']);
});

test('a workload cannot use provider login or session token administration', function () {
    [$server, , , $instanceKey] = registeredServerForLogin();
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->once()->andReturn($instanceKey);
    $this->app->instance(ServerInstanceAuthority::class, $authority);
    app(ServerLoginService::class)->issue($server->ShardIdentifier, 'instance-1', '198.51.100.7');
    $token = IssuedToken::query()->sole();

    $this->postJson('/api/v1/authentication/login', [
        'authenticatable_identifier' => $server->getKey(),
        'provider_identifier' => 'password',
        'input' => 'test',
    ])->assertForbidden();
    $this->deleteJson('/api/v1/authentication/revoke-issued-token', ['jti' => $token->getKey()])->assertUnauthorized();
    $this->deleteJson('/api/v1/authentication/revoke-all-issued-tokens')->assertUnauthorized();

    expect($token->fresh()->TokenState)->toBe('Active');
});

test('withdrawn permissions and scopes invalidate an already issued workload token', function () {
    [$server, $privateKey, $audience, $instanceKey] = registeredServerForLogin();
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->once()->andReturn($instanceKey);
    $authority->shouldNotReceive('isActive');
    $this->app->instance(ServerInstanceAuthority::class, $authority);
    $jws = decryptServerLogin(app(ServerLoginService::class)->issue($server->ShardIdentifier, 'instance-1', '198.51.100.7'), $privateKey);
    Scope::query()->whereKey('scope.workload')->update(['bIsActive' => false]);

    expect(fn () => app(BearerTokenService::class)->resolvePayloadFromBearer($jws, $audience))
        ->toThrow(RuntimeException::class, 'Workload privileges changed.');
});

test('server shard binding is idempotent and refuses accounts and duplicate bindings', function () {
    $application = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Application',
    ]);
    $account = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Account',
    ]);
    foreach (['shard.one', 'shard.two'] as $identifier) {
        Shard::query()->create(['ShardIdentifier' => $identifier, 'ShardPublicKey' => 'public profile key']);
    }

    $command = 'nova:bind-server-shard';
    $binding = ['shard' => 'shard.one', 'authenticatable' => $application->getKey()];
    $this->artisan($command, ['shard' => 'shard.one', 'authenticatable' => $account->getKey()])->assertFailed();
    $this->artisan($command, $binding)->assertSuccessful();
    $this->artisan($command, $binding)->assertSuccessful();
    $this->artisan($command, ['shard' => 'shard.two', 'authenticatable' => $application->getKey()])->assertFailed();

    $this->artisan($command, $binding + ['--route-prefix' => 'auth/path'])->assertExitCode(2);
    Shard::query()->whereKey('shard.one')->update(['bApplicationProgrammingInterface' => true]);
    $this->artisan($command, $binding + ['--route-prefix' => 'auth'])->assertSuccessful();
    $this->artisan($command, $binding + ['--vpn-access' => 'internet'])->assertExitCode(2);
    $this->artisan($command, $binding + ['--rabbit-public-inbox' => '#'])->assertExitCode(2);
    $this->artisan($command, $binding + ['--vpn-access' => 'both', '--rabbit-private-queue' => 'on'])->assertSuccessful();
    $this->artisan($command, $binding + ['--rabbit-public-inbox' => 'off'])->assertSuccessful();
    $anotherApplication = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Application',
    ]);
    Shard::query()->whereKey('shard.two')->update(['bApplicationProgrammingInterface' => true]);
    $this->artisan($command, ['shard' => 'shard.two', 'authenticatable' => $anotherApplication->getKey(), '--route-prefix' => 'auth'])
        ->assertFailed();

    $server = Server::query()->sole();
    expect($server->getKey())->toBe($application->getKey())
        ->and($server->InfrastructureVpnAccess)->toBe(ShardVpnAccess::BothNetworks)
        ->and($server->bInfrastructureRabbitPrivateQueue)->toBeTrue()
        ->and($server->bInfrastructureRabbitPublicInbox)->toBeFalse()
        ->and(Shard::query()->find('shard.one')->publicRoutePrefix())->toBe('auth')
        ->and(Shard::query()->find('shard.two')->ServerAuthenticatableIdentifier)->toBeNull();
});

function registeredServerForLogin(): array
{
    [$privateKey, $instanceKey] = newServerLoginKey('key-instance-1');
    $server = Server::factory()->create(['ShardPublicKey' => 'independent shard public key']);
    $shard = Shard::query()->create(['ShardIdentifier' => 'shard.workload', 'ShardPublicKey' => 'unused in this test']);
    $scope = Scope::query()->create(['ScopeIdentifier' => 'scope.workload', 'ScopeShard' => $shard->getKey()]);
    $role = Role::query()->create(['RoleIdentifier' => 'role.workload']);
    $role->scopes()->attach($scope->getKey(), ['RoleScopeReferenceIdentifier' => (string) Str::ulid()]);
    $server->authenticatable->roles()->attach($role->getKey(), ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);

    return [$server, $privateKey, $shard->getKey(), $instanceKey];
}

function newServerLoginKey(string $identifier): array
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_export($key, $privateKey);

    return [$privateKey, new ServerInstanceKey($identifier, openssl_pkey_get_details($key)['key'])];
}

function decryptServerLogin(string $ciphertext, string $privateKey): string
{
    $jwe = (new CompactSerializer)->unserialize($ciphertext);
    $decrypter = new JWEDecrypter(new AlgorithmManager([new RSAOAEP256, new A256GCM]));
    expect($decrypter->decryptUsingKey($jwe, JWKFactory::createFromKey($privateKey), 0))->toBeTrue();

    return $jwe->getPayload();
}

test('the registry workload credential lasts at most five minutes', function () {
    [$server, , , $instanceKey] = registeredServerForLogin();
    $server->forceFill(['InfrastructureBootstrap' => ['service' => 'package-registry']])->save();
    $authority = Mockery::mock(ServerInstanceAuthority::class);
    $authority->shouldReceive('authorizeLogin')->once()
        ->with($server->ShardIdentifier, 'registry-replica', '198.51.100.7')->andReturn($instanceKey);
    $this->app->instance(ServerInstanceAuthority::class, $authority);

    $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])
        ->postJson('/api/v1/server-login', ['application_id' => $server->ShardIdentifier, 'instance_id' => 'registry-replica'])
        ->assertOk();

    $issued = IssuedToken::query()->sole();
    $claims = json_decode($issued->TokenPayload, true, flags: JSON_THROW_ON_ERROR);
    expect($claims['exp'] - $claims['iat'])->toBe(300);
});
