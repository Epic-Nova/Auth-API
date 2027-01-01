<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RoleScopeReference;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\Authentication\RefreshSession;
use App\Services\Authentication\RequestBearer;
use App\Services\BearerTokenService;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Database\Seeders\PermissionSeeder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Serializer\CompactSerializer;

beforeEach(function (): void {
    $database = [
        'driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true,
    ];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'deployment-test'])->all(),
    ]);
    foreach ([
        '2026_05_18_230606_create_authenticatable_table.php', '2026_05_18_230608_create_accounts_table.php',
        '2026_05_18_230609_create_profiles_table.php', '2026_05_18_230621_create_issued_tokens_table.php',
    ] as $file) {
        (require database_path('migrations/AuthConnection/'.$file))->up();
    }
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45][0-5]_*.php')) as $migration) {
            (require $migration)->up();
        }
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23064[6-9]_*.php')) as $migration) {
            (require $migration)->up();
        }
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });

    $this->credential = tempnam(sys_get_temp_dir(), 'nova-gateway-verifier');
    $this->secret = Str::random(43);
    file_put_contents($this->credential, $this->secret.PHP_EOL);
    config(['infrastructure.workload_verifier_token_file' => $this->credential]);
});

afterEach(function (): void {
    unlink($this->credential);
});

test('refresh rotates a registered session once and applies current grants', function (): void {
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
    $issuer = new class
    {
        use IssuedTokenTrait, LoginTokenTrait;
    };
    $subject = ['authenticatable_id:'.$identifier, 'account_id:'.$identifier];
    $pair = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], [], ['removed-role'], $subject, 3600);
    $endpoint = '/api/v1/authentication/refresh';

    $this->withToken($pair['access_token'])->postJson($endpoint)->assertUnauthorized();
    IssuedToken::query()->whereKey($pair['access_token_jti'])->update(['TokenExpiry' => now()->subSecond()]);
    $next = $this->withToken($pair['refresh_token'])->postJson($endpoint)
        ->assertOk()->assertHeader('Cache-Control', 'no-store, private')->json();

    expect($next['refresh_token_jti'])->not->toBe($pair['refresh_token_jti'])
        ->and(IssuedToken::query()->findOrFail($pair['access_token_jti'])->TokenState)->toBe('Revoked')
        ->and(app(BearerTokenService::class)->resolvePayloadFromBearer($next['access_token'])['Roles'])->toBe([]);
    $this->withToken($pair['refresh_token'])->postJson($endpoint)->assertUnauthorized();
    $this->withToken($next['access_token'])->postJson('/api/v1/authentication/logout')->assertOk();
    $this->withToken($next['refresh_token'])->postJson($endpoint)->assertUnauthorized();
    expect(IssuedToken::query()->count())->toBe(2);
});

test('deployment verification requires an active account token and each live grant for the exact branch', function (): void {
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);
    $account = Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
    $permissions = ['com.epicnova.permissions.deployments.gateway_bypass', 'com.epicnova.permissions.environments.development',
        'com.epicnova.permissions.deployments.testing'];
    $issuer = new class
    {
        use IssuedTokenTrait;
        use LoginTokenTrait;
    };
    $subjects = ['authenticatable_id:'.$identifier, 'account_id:'.$identifier];
    $tokens = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], $permissions, [], $subjects, 3600);
    $unscoped = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], [$permissions[0]], [], $subjects, 3600);
    $foreignAudience = $issuer->generateTokenPair(['com.epicnova.cdn'], [], $permissions, [], $subjects, 3600);
    $input = ['instance_id' => 'local-auth-1', 'environment' => 'development', 'deployment' => 'testing'];
    $endpoint = '/api/v1/internal/deployment/verify';
    $headers = ['X-Infra-Authority' => $this->secret, 'Authorization' => 'Bearer '.$tokens['access_token']];

    $this->postJson($endpoint, $input, ['Authorization' => $headers['Authorization']])->assertForbidden();
    $this->postJson($endpoint, $input, ['X-Infra-Authority' => $this->secret])->assertUnauthorized();
    $this->postJson($endpoint, $input, $headers)->assertForbidden();
    foreach ($permissions as $permission) {
        Permission::query()->create(['PermissionIdentifier' => $permission]);
        AuthenticatablePermissionReference::query()->create([
            'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => $identifier,
            'PermissionIdentifier' => $permission,
        ]);
    }
    $this->postJson($endpoint, $input, $headers)->assertOk()->assertExactJson(['allowed' => true]);
    $this->postJson($endpoint, [...$input, 'environment' => 'staging'], $headers)->assertForbidden();
    $this->postJson($endpoint, [...$input, 'deployment' => 'release'], $headers)->assertForbidden();
    $this->postJson($endpoint, [...$input, 'instance_id' => 'other.auth-api'], $headers)->assertUnprocessable();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$unscoped['access_token']])->assertForbidden();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$foreignAudience['access_token']])->assertUnauthorized();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$tokens['refresh_token']])->assertUnauthorized();

    Permission::query()->whereKey($permissions[1])->update(['bIsActive' => false]);
    $this->postJson($endpoint, $input, $headers)->assertForbidden();
    $account->forceFill(['ClosedAt' => now()])->save();
    $this->postJson($endpoint, $input, $headers)->assertUnauthorized();
});

function gatewayAccount(): array
{
    $id = (string) Str::uuid();
    $identity = Authenticatable::query()->create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $id, 'Region' => 'Europe']);
    $role = 'com.epicnova.role.tester';
    $scope = 'com.epicnova.scope.deployments';
    $shard = 'com.epicnova.shard.core';
    Role::query()->create(['RoleIdentifier' => $role]);
    Shard::query()->create(['ShardIdentifier' => $shard, 'ShardPublicKey' => 'test']);
    Scope::query()->create(['ScopeIdentifier' => $scope, 'ScopeShard' => $shard]);
    RoleScopeReference::query()->create([
        'RoleScopeReferenceIdentifier' => (string) Str::ulid(), 'RoleIdentifier' => $role, 'ScopeIdentifier' => $scope,
    ]);
    AuthenticatableRoleReference::query()->create([
        'AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(), 'RoleIdentifier' => $role, 'AuthenticatableIdentifier' => $id,
    ]);
    foreach (['deployments.gateway_bypass', 'environments.development', 'deployments.testing', 'deployments.release', 'deployment.approved'] as $name) {
        $permission = 'com.epicnova.permissions.'.$name;
        Permission::query()->create(['PermissionIdentifier' => $permission]);
        AuthenticatablePermissionReference::query()->create([
            'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => $id,
            'PermissionIdentifier' => $permission,
        ]);
    }

    config([
        'infrastructure.gateway_access.environment.development.Roles' => [$role],
        'infrastructure.gateway_access.deployment.testing.Permissions' => ['com.epicnova.permissions.deployment.approved'],
    ]);
    $issuer = new class
    {
        use IssuedTokenTrait, LoginTokenTrait;
    };
    $grants = RefreshSession::privileges($identity);
    $session = $issuer->generateTokenPair($grants['aud'], $grants['Scopes'], $grants['Permissions'], $grants['Roles'],
        ['authenticatable_id:'.$id, 'account_id:'.$id], 120);

    return [$session, ['environment' => 'development', 'deployment' => 'testing', 'shard' => $shard], $id];
}

function deploymentTokenStore(): object
{
    // CI can exercise the exact Redis commands against a private, disposable Unix socket.
    $socket = getenv('NOVA_TOKEN_REDIS_SOCKET');
    if ($socket !== false && $socket !== '') {
        config([
            'database.redis.client' => 'predis',
            'database.redis.cache' => ['scheme' => 'unix', 'path' => $socket],
        ]);

        return Redis::connection('cache');
    }
    $store = new class
    {
        private array $values = [];

        public function setex(string $key, int $ttl, string $value): bool
        {
            $this->values[$key] = [$value, $ttl];

            return true;
        }

        public function get(string $key): ?string
        {
            return $this->values[$key][0] ?? null;
        }

        public function ttl(string $key): int
        {
            return $this->values[$key][1] ?? -2;
        }

        public function del(string $key): void
        {
            unset($this->values[$key]);
        }
    };
    Redis::shouldReceive('connection')->with('cache')->andReturn($store);

    return $store;
}

test('deployment exchange binds signed or minimized grants and revokes both with the parent session', function (bool $compact): void {
    [$session, $target, $id] = gatewayAccount();
    $redis = deploymentTokenStore();
    $exchange = '/api/v1/authentication/deployment-token';
    $context = '/api/v1/internal/deployment/context';
    $verify = '/api/v1/internal/deployment/verify';
    $bearer = ['Authorization' => 'Bearer '.$session['access_token']];
    $issued = $this->postJson($exchange, [...$target, 'bMinimizeTokenSize' => $compact], $bearer)
        ->assertOk()->assertHeader('Cache-Control', 'no-store, private')->json();
    $token = $issued['access_token'];
    $claims = json_decode((new CompactSerializer)->unserialize($token)->getPayload(), true, 16, JSON_THROW_ON_ERROR);
    $key = 'gateway:token:'.$claims['jti'];
    $record = $redis->get($key);
    expect($issued['expires_in'])->toBeBetween(1, 120)
        ->and($redis->ttl($key))->toBeBetween(1, 120)
        ->and($claims['parent_jti'])->toBe($session['access_token_jti']);
    if ($compact) {
        expect($claims)->not->toHaveKeys(['Environment', 'Deployment', 'Shard', 'Scopes', 'Permissions', 'Roles', 'aud']);
        expect(hash('sha256', $record))->toBe($claims['context_sha256']);
        $decoded = json_decode($record, true, 8, JSON_THROW_ON_ERROR);
        expect($decoded['account'])->toBe($id);
        $grants = $decoded['context'];
    } else {
        expect($record)->toBe($id);
        $grants = $claims;
    }
    expect($grants['Environment'])->toBe('development')
        ->and($grants['Deployment'])->toBe('testing')
        ->and($grants['Shard'])->toBe($target['shard'])
        ->and($grants['aud'])->toBe([$target['shard']])
        ->and($grants['Roles'])->toBe(['com.epicnova.role.tester'])
        ->and($grants['Scopes'])->toBe(['com.epicnova.scope.deployments'])
        ->and($grants['Permissions'])->toContain('com.epicnova.permissions.deployments.testing');

    $headers = ['Authorization' => 'Bearer '.$token, 'X-Infra-Authority' => $this->secret];
    $resolve = fn (array $headers) => $this->call('POST', $context, [], [], [], [
        'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json',
        'HTTP_AUTHORIZATION' => $headers['Authorization'], 'HTTP_X_INFRA_AUTHORITY' => $headers['X-Infra-Authority'],
    ], '{}');
    $resolve($headers)->assertOk()->assertExactJson(['allowed' => true] + $target);
    $resolve([...$headers, 'X-Infra-Authority' => 'invalid'])->assertForbidden();
    $resolve([...$headers, ...$bearer])->assertForbidden();
    $resolve([...$headers, 'Authorization' => 'Bearer '.$token.'x'])->assertUnauthorized();
    $this->postJson($context, $target, $headers)->assertForbidden();
    $this->postJson($exchange, $target, $headers)->assertUnauthorized();

    $input = ['instance_id' => 'auth-1'] + $target;
    $this->postJson($verify, $input, $headers)->assertOk();
    $this->postJson($verify, [...$input, 'deployment' => 'release'], $headers)->assertForbidden();
    $this->postJson($verify, [...$input, 'shard' => 'other.api'], $headers)->assertForbidden();

    if ($compact) {
        $redis->setex($key, 60, str_replace('testing', 'release', $record));
        $resolve($headers)->assertUnauthorized();
    }
    $redis->del($key);
    $resolve($headers)->assertStatus($compact ? 401 : 200);
    $redis->setex($key, 60, $record);
    config(['infrastructure.gateway_access.environment.development.Roles' => ['new.role']]);
    $resolve($headers)->assertForbidden();
    config(['infrastructure.gateway_access.environment.development.Roles' => ['com.epicnova.role.tester']]);
    Permission::query()->whereKey('com.epicnova.permissions.deployment.approved')->update(['bIsActive' => false]);
    $resolve($headers)->assertForbidden();
    Permission::query()->whereKey('com.epicnova.permissions.deployment.approved')->update(['bIsActive' => true]);
    $resolve($headers)->assertOk();
    $this->postJson('/api/v1/authentication/logout', [], $bearer)->assertOk();
    $resolve($headers)->assertUnauthorized();
})->with([false, true]);

test('exchange refuses unrecognized fields, unsigned grants and unavailable tracking', function (): void {
    [$session, $target] = gatewayAccount();
    $headers = ['Authorization' => 'Bearer '.$session['access_token']];
    $exchange = '/api/v1/authentication/deployment-token';
    $this->postJson($exchange, $target)->assertUnauthorized();
    foreach (['1', 1, null, [], 'false'] as $invalid) {
        $this->postJson($exchange, [...$target, 'bMinimizeTokenSize' => $invalid], $headers)->assertUnprocessable();
    }
    $this->postJson($exchange, [...$target, 'roles' => ['admin']], $headers)->assertUnprocessable();
    $this->postJson($exchange, [...$target, 'environment' => 'staging'], $headers)->assertForbidden();
    $this->postJson($exchange, [...$target, 'shard' => 'other.api'], $headers)->assertForbidden();
    Redis::shouldReceive('connection')->with('cache')->andThrow(new RuntimeException('unavailable'));
    $this->postJson($exchange, $target, $headers)->assertServiceUnavailable();
    $this->postJson($exchange, [...$target, 'bMinimizeTokenSize' => true], $headers)->assertServiceUnavailable();
    expect(IssuedToken::query()->count())->toBe(1);
});

test('authenticated deployment verification is rate limited separately from invalid gateways', function (): void {
    config(['infrastructure.gateway_verifications_per_minute' => 1]);
    $context = '/api/v1/internal/deployment/context';
    $headers = ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json', 'HTTP_X_INFRA_AUTHORITY' => $this->secret];
    $this->postJson($context)->assertForbidden();
    $this->call('POST', $context, [], [], [], $headers, '{}')->assertUnauthorized();
    $this->call('POST', $context, [], [], [], $headers, '{}')->assertTooManyRequests();
    $this->postJson('/api/v1/internal/deployment/verify', [], ['X-Infra-Authority' => $this->secret])->assertUnprocessable();
});

test('published gateway discovery resolves a real Nova ID portal deployment bearer and preserves portal scope', function (): void {
    [, $target, $id] = gatewayAccount();
    deploymentTokenStore();
    // The production attachable definition uses a MariaDB SET column. Use its SQLite projection for discovery.
    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->string('AttachableDataDescription')->nullable();
        $table->string('AttachableForType');
        $table->string('AttachmentPossibility')->default('InSettings');
        $table->string('AccessType')->default('NeedsAuthentication');
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
    });
    foreach ([
        '2026_05_18_230616_create_attached_data_table.php',
        '2026_07_23_000001_create_oauth_clients_table.php',
        '2026_07_23_000004_add_endpoint_discovery_to_attachable_data.php',
        '2026_07_23_000006_add_application_endpoint_schema_attachable.php',
        '2026_11_29_160000_create_published_auth_contracts.php',
    ] as $file) {
        (require database_path('migrations/AuthConnection/'.$file))->up();
    }
    DB::usingConnection('RestrictionsConnection', function (): void {
        (require database_path('migrations/RestrictionsConnection/2026_11_02_184815_add_public_route_prefix_to_shards.php'))->up();
    });
    $server = Server::factory()->create(['ShardPublicKey' => 'test profile key', 'PublicRoutePrefix' => 'auth']);
    config(['infrastructure.auth_identity_uuid' => $server->getKey(), 'infrastructure.auth_shard_identifier' => $server->ShardIdentifier]);
    $this->artisan('nova:publish-api-schema')->assertSuccessful();

    $setting = 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE';
    $previous = getenv($setting);
    $secret = Str::random(48);
    $client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => (string) Str::uuid(), 'ClientName' => 'Portal deployment test',
        'ClientSecretHash' => Hash::make($secret), 'AllowedAudiences' => [PortalAccountAccess::AUDIENCE], 'AllowedScopes' => ['portal.network.read'],
    ])->refresh();
    $file = tempnam(sys_get_temp_dir(), 'nova-token-portal-client');
    file_put_contents($file, $client->getKey());
    putenv($setting.'='.$file);
    try {
        $portal = app(PortalAccountAccess::class);
        $old = $portal->issue(Authenticatable::query()->findOrFail($id), $client)['access_token'];
        $exchange = '/api/v1/authentication/deployment-token';
        $shardGrant = 'com.epicnova.permissions.shards.'.$target['shard'];
        $this->seed(PermissionSeeder::class);
        expect(Permission::query()->findOrFail($shardGrant)->bIsActive)->toBeTrue();
        AuthenticatablePermissionReference::query()->create([
            'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => $id,
            'PermissionIdentifier' => $shardGrant,
        ]);
        // An older portal token cannot silently gain a newly assigned permission.
        $this->withToken($old)->postJson($exchange, $target)->assertForbidden();
        $parent = $portal->issue(Authenticatable::query()->findOrFail($id), $client)['access_token'];
        $resolve = '/api/v1/discovery/endpoints/resolve?';
        $authority = ['X-Infra-Authority' => $this->secret];
        $this->withToken($parent)->getJson($resolve.http_build_query(['method' => 'POST', 'path' => $exchange]), $authority)
            ->assertOk()->assertJsonPath('data.operation', 'authentication.deployment-token')
            ->assertJsonPath('data.path', '/api/auth/v1/authentication/deployment-token')
            ->assertJsonPath('forward_bearer', true);
        $access = $this->withToken($parent)->postJson($exchange, [...$target, 'bMinimizeTokenSize' => true],
            ['X-Epic-Nova-Auth-Operation' => 'authentication.deployment-token'])->assertOk()->json('access_token');
        $claims = app(BearerTokenService::class)->resolvePayloadFromBearer($access);
        expect($claims['aud'])->toBe([PortalAccountAccess::AUDIENCE])
            ->and($claims['Scopes'])->toBe(['portal.network.read'])
            ->and($claims['token_use'])->toBe(PortalAccountAccess::USE)
            ->and($claims['client_id'])->toBe($client->getKey());

        $network = [...$target, 'network' => 'studio', 'bMinimizeTokenSize' => true];
        $this->withToken($parent)->postJson($exchange, [...$network, 'network' => 'untrusted/path'])->assertUnprocessable();
        $this->withToken($parent)->postJson($exchange, [...$network, 'bMinimizeTokenSize' => false])->assertForbidden();
        $scoped = $this->withToken($parent)->postJson($exchange, $network)->assertOk()->json('access_token');
        $binding = app(BearerTokenService::class)->resolvePayloadFromBearer($scoped);
        expect($binding['Network'])->toBe('studio')->and($binding['Environment'])->toBe('development')
            ->and($binding['Deployment'])->toBe('testing')->and($binding['jti'])->not->toBe($claims['jti']);
        $this->withToken($scoped)->postJson($exchange, $network)->assertUnauthorized();
        $this->withToken($scoped)->postJson('/api/v1/internal/deployment/verify', ['instance_id' => 'auth-1'] + $target,
            ['X-Infra-Authority' => $this->secret])->assertForbidden();
        $role = \App\Services\NetworkApplicationOwnership::ROLE;
        Role::query()->firstOrCreate(['RoleIdentifier' => $role]);
        $reference = AuthenticatableRoleReference::query()->create([
            'AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(),
            'RoleIdentifier' => $role, 'AuthenticatableIdentifier' => $id,
        ]);
        $admin = $portal->issue(Authenticatable::query()->findOrFail($id), $client)['access_token'];
        $destination = [...$network, 'environment' => 'staging', 'deployment' => 'beta'];
        $this->withToken($admin)->postJson($exchange, $destination)->assertForbidden();
        $original = config('infrastructure.auth_shard_identifier');
        config(['infrastructure.auth_shard_identifier' => $target['shard']]);
        $this->withToken($parent)->postJson($exchange, $destination)->assertForbidden();
        $bound = $this->withToken($admin)->postJson($exchange, $destination)->assertOk()->json('access_token');
        $this->withToken($bound)->postJson('/api/v1/authentication/validate')->assertOk()->assertJsonPath('payload.Network', 'studio');
        config(['infrastructure.gateway_access.deployment.beta.Roles' => ['extra']]);
        $this->withToken($admin)->postJson($exchange, $destination)->assertForbidden();
        config(['infrastructure.gateway_access.deployment.beta.Roles' => []]);
        $reference->delete();
        expect(fn () => app(BearerTokenService::class)->resolvePayloadFromBearer($bound))->toThrow(RuntimeException::class);
        config(['infrastructure.auth_shard_identifier' => $original]);

        $protected = $resolve.http_build_query(['method' => 'GET', 'path' => '/api/v1/accounts/list']);
        $this->withToken($access)->getJson($protected, $authority)
            ->assertOk()->assertJsonPath('data.operation', 'accounts.list')->assertJsonPath('forward_bearer', true);
        $this->call('POST', '/api/v1/internal/deployment/context', [], [], [], [
            'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json',
            'HTTP_AUTHORIZATION' => 'Bearer '.$access, 'HTTP_X_INFRA_AUTHORITY' => $this->secret,
        ], '{}')->assertOk()->assertExactJson(['allowed' => true] + $target);
        $this->withToken($access)->postJson($exchange, $target)->assertUnauthorized();
        $this->withToken($access)->postJson('/api/v1/native-login/decision', ['user_code' => 'ABCDE-FGHJK', 'decision' => 'approve'])
            ->assertStatus(409)->assertJsonPath('error', 'invalid_user_code');
        $this->withoutToken()->postJson('/api/v1/oauth/introspect', [
            'client_id' => $client->getKey(), 'client_secret' => $secret, 'token' => $access,
        ])->assertOk()->assertExactJson(['active' => false]);
        $connection = DB::connection('AuthConnection');
        $connection->enableQueryLog();
        try {
            $this->withToken($access)->postJson('/api/v1/authentication/validate', [], [
                'X-Epic-Nova-Auth-Operation' => 'authentication.validate',
            ])->assertOk()->assertJsonPath('payload.Shard', $target['shard']);
            $reads = collect($connection->getQueryLog())->filter(fn (array $entry) => str_contains($entry['query'], 'IssuedTokens'));
            expect($reads)->toHaveCount(2); // One child lookup and one parent check across both middleware.
        } finally {
            $connection->disableQueryLog();
        }
        Permission::query()->whereKey($shardGrant)->update(['bIsActive' => false]);
        $this->withToken($access)->getJson($protected, $authority)->assertUnauthorized();
        Permission::query()->whereKey($shardGrant)->update(['bIsActive' => true]);
        $client->update(['IsActive' => false]);
        $this->withToken($access)->getJson($protected, $authority)->assertUnauthorized();
    } finally {
        putenv($previous === false ? $setting : $setting.'='.$previous);
        unlink($file);
    }
});

test('middleware reuses successful checks only for identical credentials on exactly one request', function (): void {
    $request = Request::create('/api/v1/authentication/validate', 'POST');
    $request->headers->set('Authorization', 'Bearer first');
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('first')->once()->andReturn(['jti' => 'one']);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('second')->twice()->andReturn(['jti' => 'two']);
    expect(RequestBearer::resolve($request, $tokens))->toBe(['jti' => 'one'])
        ->and(RequestBearer::resolve($request, $tokens))->toBe(['jti' => 'one']);
    $request->headers->set('Authorization', 'Bearer second');
    expect(RequestBearer::resolve($request, $tokens))->toBe(['jti' => 'two'])
        ->and(RequestBearer::resolve($request->duplicate(), $tokens))->toBe(['jti' => 'two']);
});

test('existing full tokens survive a Redis outage while compact reads fail closed and SQL revocation still applies', function (): void {
    [$session, $target] = gatewayAccount();
    $exchange = '/api/v1/authentication/deployment-token';
    $headers = ['Authorization' => 'Bearer '.$session['access_token']];
    $connection = Mockery::mock();
    $connection->shouldReceive('setex')->twice()->andReturn(true);
    $connection->shouldReceive('get')->once()->andThrow(new RuntimeException('unreachable'));
    Redis::shouldReceive('connection')->with('cache')->andReturn($connection);
    $full = $this->postJson($exchange, $target, $headers)->assertOk()->json('access_token');
    $short = $this->postJson($exchange, [...$target, 'bMinimizeTokenSize' => true], $headers)->assertOk()->json('access_token');
    expect(strlen($short))->toBeLessThan(strlen($full));
    $resolve = fn (string $token) => $this->call('POST', '/api/v1/internal/deployment/context', [], [], [], [
        'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json',
        'HTTP_AUTHORIZATION' => 'Bearer '.$token, 'HTTP_X_INFRA_AUTHORITY' => $this->secret,
    ], '{}');
    $resolve($short)->assertServiceUnavailable()->assertExactJson(['allowed' => false]);
    $resolve($full)->assertOk();
    Shard::query()->whereKey($target['shard'])->update(['bIsActive' => false]);
    $resolve($full)->assertForbidden();
    Shard::query()->whereKey($target['shard'])->update(['bIsActive' => true]);
    $this->withToken($full)->deleteJson('/api/v1/authentication/revoke')->assertOk();
    $resolve($full)->assertUnauthorized();
    $this->withToken($session['access_token'])->postJson('/api/v1/authentication/validate')->assertOk();
});
