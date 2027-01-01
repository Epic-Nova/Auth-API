<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticatableUpdateLog;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Shard;
use App\Services\BearerTokenService;
use App\Services\ControllerCatalogue;
use App\Services\DeveloperAccess;
use App\Services\FieldAccess;
use App\Services\NetworkApplicationOwnership;
use App\Services\ServerWorkloadPrivileges;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function () {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    foreach ([
        'AuthConnection' => [
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_05_18_230625_create_authenticatable_update_logs_table.php',
            '2026_07_23_000001_create_oauth_clients_table.php',
            '2026_07_23_000003_add_application_identity_to_oauth_clients_table.php',
            '2026_07_23_000005_add_application_owner_to_authenticatable.php',
            '2027_01_01_115359_add_developer_owner_to_oauth_clients.php',
        ],
        'RestrictionsConnection' => [
            '2026_05_18_230642_create_roles_table.php',
            '2026_05_18_230643_create_shards_table.php',
            '2026_05_18_230653_create_authenticatable_role_references_table.php',
            '2026_05_18_230657_create_banned_authenticatable_table.php',
            '2026_05_18_230658_create_banned_authenticatable_banned_in_table.php',
            '2026_11_29_000003_add_network_delivery_to_shards.php',
        ],
    ] as $connection => $files) {
        DB::purge($connection);
        DB::usingConnection($connection, function () use ($connection, $files): void {
            foreach ($files as $file) {
                (require database_path('migrations/'.$connection.'/'.$file))->up();
            }
        });
    }
    Role::query()->create(['RoleIdentifier' => NetworkApplicationOwnership::ROLE]);
});

function networkApplicationOwner(bool $withRole = true): Account
{
    $identity = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Account']);
    if ($withRole) {
        $identity->roles()->attach(NetworkApplicationOwnership::ROLE, ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
    }

    return Account::query()->create(['AccountIdentifier' => $identity->getKey(), 'Region' => 'Europe']);
}

function networkApplicationOwnerPayload(Account $owner): array
{
    return [
        'jti' => fake()->uuid(),
        'sub' => ['authenticatable_id:'.$owner->getKey(), 'account_id:'.$owner->getKey()],
        'Roles' => [NetworkApplicationOwnership::ROLE],
    ];
}

test('binds an Application only to an active network administrator Account', function () {
    $owner = networkApplicationOwner();
    $other = networkApplicationOwner();
    $member = networkApplicationOwner(false);
    $application = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Application']);
    $this->artisan('nova:bind-application-owner', ['application' => $application->getKey(), 'account' => $member->getKey()])
        ->assertFailed();
    $this->artisan('nova:bind-application-owner', ['application' => $member->getKey(), 'account' => $owner->getKey()])
        ->assertFailed();
    for ($attempt = 0; $attempt < 2; $attempt++) {
        $this->artisan('nova:bind-application-owner', ['application' => $application->getKey(), 'account' => $owner->getKey()])
            ->assertSuccessful();
    }
    $this->artisan('nova:bind-application-owner', ['application' => $application->getKey(), 'account' => $other->getKey()])
        ->assertFailed();
    expect($application->refresh()->ApplicationOwnerAccountIdentifier)->toBe($owner->getKey())
        ->and($application->isFillable('ApplicationOwnerAccountIdentifier'))->toBeFalse()
        ->and($application->toArray())->not->toHaveKey('ApplicationOwnerAccountIdentifier');
    expect(fn () => $application->forceFill(['ApplicationOwnerAccountIdentifier' => fake()->uuid()])->save())
        ->toThrow(QueryException::class);
});

test('lists only owned Applications and rechecks real current Account role membership', function () {
    $owner = networkApplicationOwner();
    $other = networkApplicationOwner();
    $generalAdmin = networkApplicationOwner(false);
    $owned = Server::factory()->create(['ShardPublicKey' => 'public registration key']);
    $foreign = Server::factory()->create(['ShardPublicKey' => 'public registration key']);
    $unbound = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Application']);
    $unowned = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Application']);
    $bindings = app(NetworkApplicationOwnership::class);
    expect($bindings->bind($owned->getKey(), $owner->getKey()))->toBeTrue()
        ->and($bindings->bind($unbound->getKey(), $owner->getKey()))->toBeTrue()
        ->and($bindings->bind($foreign->getKey(), $other->getKey()))->toBeTrue();

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with(null)->andThrow(new RuntimeException('Missing token.'));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('user')->andReturn(networkApplicationOwnerPayload($owner));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(array_replace(
        networkApplicationOwnerPayload($generalAdmin), ['Roles' => ['com.epicnova.roles.admin']],
    ));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('delegated')->andReturn(
        networkApplicationOwnerPayload($owner) + ['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code'],
    );
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('mismatched')->andReturn(array_replace(
        networkApplicationOwnerPayload($owner),
        ['sub' => ['authenticatable_id:'.$owner->getKey(), 'account_id:'.$other->getKey()]],
    ));

    $path = '/api/v1/network-admin/applications';
    $this->getJson($path)->assertUnauthorized();
    $this->withToken('admin')->getJson($path)->assertForbidden();
    $this->withToken('delegated')->getJson($path)->assertForbidden();
    $this->withToken('mismatched')->getJson($path)->assertForbidden();
    $this->withToken('user')->getJson($path.'?account_id='.$other->getKey())
        ->assertOk()
        ->assertJsonPath('schema_version', 1)
        ->assertJsonPath('pagination', ['page' => 1, 'per_page' => 20, 'total' => 2])
        ->assertJsonFragment(['application_id' => $owned->getKey(), 'shard_id' => $owned->ShardIdentifier, 'shard_active' => $owned->bIsActive])
        ->assertJsonFragment(['application_id' => $unbound->getKey(), 'shard_id' => null, 'shard_active' => null])
        ->assertJsonMissing(['application_id' => $foreign->getKey()])
        ->assertJsonMissing(['application_id' => $unowned->getKey()]);
    $this->getJson($path.'?page=2&per_page=1')->assertOk()->assertJsonCount(1, 'data');
    $this->getJson($path.'?page=101&per_page=101')->assertUnprocessable()->assertJsonValidationErrors(['page', 'per_page']);
    $policy = [
        'enabled' => true, 'min_replicas' => 1, 'max_replicas' => 3,
        'scale_up_percent' => 70, 'scale_down_percent' => 25, 'cooldown_seconds' => 60,
    ];
    $ownedScaling = $path.'/'.$owned->getKey().'/scaling';
    $owned->forceFill(['InfrastructureScaling' => ['enabled' => false]])->save();
    $this->getJson($ownedScaling)->assertOk()->assertJsonCount(0, 'policy');
    $this->putJson($ownedScaling, [...$policy, 'min_replicas' => 4])->assertUnprocessable();
    $this->putJson($path.'/'.$foreign->getKey().'/scaling', $policy)->assertNotFound();
    $this->putJson($ownedScaling, $policy)->assertOk()->assertJsonPath('policy', $policy);
    $this->getJson($ownedScaling)->assertOk()->assertJsonPath('policy', $policy);
    expect($owned->refresh()->InfrastructureScaling)->toBe(['enabled' => false, 'horizontal' => $policy]);

    $owner->authenticatable->roles()->detach(NetworkApplicationOwnership::ROLE);
    $this->getJson($path)->assertForbidden();
});

test('requires an active registered signed Account session at the owner boundary', function () {
    config(['auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'owner-test'])->all()]);
    $owner = networkApplicationOwner();
    $issuer = new class
    {
        use IssuedTokenTrait;
        use LoginTokenTrait;
    };
    $claims = networkApplicationOwnerPayload($owner);
    $tokens = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], [], $claims['Roles'], $claims['sub'], 60);
    $path = '/api/v1/network-admin/applications';

    $this->withToken($tokens['access_token'])->getJson($path)
        ->assertOk()->assertJsonPath('pagination.total', 0);
    IssuedToken::query()->whereKey($tokens['access_token_jti'])->update(['TokenState' => 'Revoked']);
    $this->getJson($path)->assertUnauthorized();
    $this->postJson('/api/v1/authentication/refresh')->assertUnauthorized();
});

test('registers a private Package Registry with only registry S3 vault access', function () {
    $owner = networkApplicationOwner();
    $member = networkApplicationOwner(false);
    $authority = 'infra.auth-api';
    $registry = 'infra.package-registry';
    $application = (string) Str::uuid();
    $keyFile = tempnam(sys_get_temp_dir(), 'registry-profile-');
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $publicKey = openssl_pkey_get_details($key)['key'];
    file_put_contents($keyFile, $publicKey);
    config(['infrastructure.auth_shard_identifier' => $authority]);

    try {
        DB::usingConnection('RestrictionsConnection', function (): void {
            foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*_table.php')) as $file) {
                if (! preg_match('/23064[23]|23065[378]/', basename($file))) {
                    (require $file)->up();
                }
            }
        });
        Shard::query()->forceCreate([
            'ShardIdentifier' => $authority,
            'ShardPublicKey' => trim($publicKey),
            'bApplicationProgrammingInterface' => true,
        ]);
        $arguments = ['shard' => $registry, 'application-uuid' => $application,
            'owner-uuid' => $owner->getKey(), 'public-key-file' => $keyFile];
        $this->artisan('infra:seed-package-registry', [...$arguments, 'owner-uuid' => $member->getKey()])
            ->expectsOutput('The registry must belong to an active network administrator Account.')
            ->assertFailed();
        expect(Authenticatable::query()->find($application))->toBeNull()
            ->and(Shard::query()->find($registry))->toBeNull();
        $this->artisan('infra:seed-package-registry', $arguments)->assertSuccessful();
        $this->artisan('infra:seed-package-registry', $arguments)->assertSuccessful();

        $shard = Shard::query()->findOrFail($registry);
        $identity = Authenticatable::query()->findOrFail($application);
        $privileges = ServerWorkloadPrivileges::resolve($identity);
        expect($identity->ApplicationOwnerAccountIdentifier)->toBe($owner->getKey())
            ->and($shard->InfrastructureVpnAccess->value)->toBe('private')
            ->and($shard->InfrastructureBootstrap)->toBe([
                'service' => 'package-registry',
                'access' => ['kvs' => ['read' => ['registry.s3.'], 'write' => ['registry.s3.']]],
            ])
            ->and($privileges['Permissions'])->toBe([])
            ->and($privileges['Scopes'])->toBe(['keyforge.kvs.read', 'keyforge.kvs.write'])
            ->and($privileges['aud'])->toBe([$authority, $registry]);

        DB::usingConnection('AuthConnection', function (): void {
            DB::connection('AuthConnection')->getSchemaBuilder()->create('AttachableData', function (Blueprint $table): void {
                $table->string('AttachableDataName')->primary();
                $table->string('AttachableDataCategory');
                $table->string('AttachableDataDescription');
                $table->string('AttachableForType');
                $table->string('AccessType');
                $table->boolean('bCanHaveMultiple');
                $table->integer('MaxAllowedCharacters');
            });
            foreach ([
                '2026_05_18_230616_create_attached_data_table.php',
                '2026_11_29_150100_seed_package_registry_attachment_definitions.php',
            ] as $file) {
                (require database_path('migrations/AuthConnection/'.$file))->up();
            }
        });
        $path = '/api/v1/internal/package-registry/'.$registry.'/state';
        $role = 'com.epicnova.roles.package-registry-workload';
        $payload = [
            'token_use' => IssuedToken::WORKLOAD_USE,
            'application_id' => $registry,
            'sub' => ['authenticatable_id:'.$application],
            'Roles' => [$role],
        ];
        $tokens = $this->mock(BearerTokenService::class);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with(null, $registry)->andThrow(new RuntimeException);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with('good', $registry)->andReturn($payload);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with('no-role', $registry)
            ->andReturn(array_replace($payload, ['Roles' => []]));
        $this->getJson($path)->assertUnauthorized();
        $this->withToken('no-role')->getJson($path)->assertForbidden();
        $this->withToken('good')->getJson($path)->assertOk()->assertJsonPath('revision', 0);
        $digest = str_repeat('1', 64);
        $body = ['expected_revision' => 0,
            'storage' => ['schema_version' => 1, 'selected' => 'cdn', 'configs' => (object) []],
            'destinations' => ['demo-1.0.0' => ['provider' => 'cdn', 'digest' => $digest, 'size' => 18]],
        ];
        $this->putJson($path, $body)->assertOk()->assertJsonPath('revision', 1);
        $this->putJson($path, $body)->assertConflict();
        $this->getJson($path)->assertOk()->assertJsonPath('storage.selected', 'cdn')
            ->assertJsonFragment(['digest' => $digest]);
        $this->putJson($path, array_replace($body, [
            'expected_revision' => 1,
            'storage' => ['schema_version' => 1, 'selected' => 's3', 'configs' => ['s3' => ['secret_access_key' => 'prohibited']]],
        ]))->assertUnprocessable();
        $this->getJson($path)->assertOk()->assertJsonPath('revision', 1)->assertJsonPath('storage.selected', 'cdn');

        $assignments = '/api/v1/internal/package-registry/'.$registry.'/assignments';
        $this->withToken('no-role')->getJson($assignments)->assertForbidden();
        $this->withToken('good')->getJson($assignments)->assertOk()->assertJsonPath('revision', 0);

        $pin = ['environment' => 'development', 'deployment' => 'testing', 'service' => 'api', 'instance' => 'instance-1',
            'key' => 'demo-1.0.0', 'package' => '@demo/api', 'version' => '1.0.0', 'sha256' => $digest, 'retireAt' => null];
        $namespacePin = $pin;
        unset($namespacePin['instance'], $namespacePin['retireAt']);
        $assignmentBody = ['expected_revision' => 0, 'state' => ['version' => 1, 'assignments' => [$pin, $namespacePin],
            'grace' => (object) ['demo-1.0.0' => null], 'descriptions' => (object) []]];
        $this->putJson($assignments, $assignmentBody)->assertOk()->assertJsonPath('revision', 1);
        $this->getJson($assignments)->assertOk()->assertJsonPath('state.assignments.0.instance', 'instance-1')
            ->assertJsonPath('state.assignments.0.retireAt', null)
            ->assertJsonPath('state.assignments.1.service', 'api')->assertJsonMissingPath('state.assignments.1.instance');
        $this->putJson($assignments, $assignmentBody)->assertConflict();
        $assignmentBody['expected_revision'] = 1;
        $assignmentBody['state']['assignments'][0]['retireAt'] = '2026-02-31T18:00:00.000Z';
        $this->putJson($assignments, $assignmentBody)->assertUnprocessable();
        $assignmentBody['state']['assignments'][0]['retireAt'] = '2026-12-02T18:00:00.000Z';
        $this->putJson($assignments, $assignmentBody)->assertOk()->assertJsonPath('revision', 2);
    } finally {
        unlink($keyFile);
    }
});

test('creates and edits only owned server profiles and protects platform-controlled settings', function () {
    $owner = networkApplicationOwner();
    $other = networkApplicationOwner();
    $application = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Application']);
    $foreign = Server::factory()->create();
    $bindings = app(NetworkApplicationOwnership::class);
    expect($bindings->bind($application->getKey(), $owner->getKey()))->toBeTrue()
        ->and($bindings->bind($foreign->getKey(), $other->getKey()))->toBeTrue();
    $foreign->forceFill(['InfrastructureBootstrap' => ['service' => 'other-service']])->save();

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('owner')->andReturn(networkApplicationOwnerPayload($owner));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('operator')->andReturn(array_replace(
        networkApplicationOwnerPayload($owner), ['Roles' => [NetworkApplicationOwnership::ROLE, 'com.epicnova.roles.admin']],
    ));
    Role::query()->create(['RoleIdentifier' => 'com.epicnova.roles.admin']);
    $owner->authenticatable->roles()->attach('com.epicnova.roles.admin', ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);

    $base = '/api/v1/network-admin/server-profiles';
    $applicationId = $application->getKey();
    $profile = $base.'/'.$applicationId;
    $key = openssl_pkey_new(['private_key_bits' => 2048]);
    $public = trim(openssl_pkey_get_details($key)['key']);
    $input = ['application_id' => $applicationId, 'shard_id' => 'tests.profile', 'public_key' => $public, 'active' => true];

    $this->withToken('owner')->getJson($base)->assertOk()->assertJsonPath('data.0.label', 'Unbound Application');
    $this->getJson($base.'?search=other-service')->assertOk()->assertJsonCount(0, 'data');
    $this->getJson($base.'/'.$foreign->getKey())->assertNotFound();
    $this->postJson($base, [...$input, 'public_key' => 'invalid'])->assertUnprocessable();
    $this->postJson($base, [...$input, 'vpn_access' => 'both'])->assertForbidden();
    $this->postJson($base, $input)->assertCreated()->assertJsonPath('profile.vpn_access', 'private');
    $this->postJson($base, $input)->assertConflict();
    $this->getJson($base.'?search=tests.profile')->assertOk()->assertJsonPath('data.0.application_id', $applicationId);
    $this->patchJson($profile, ['description' => 'Local server', 'rabbit_private_queue' => true, 'bootstrap' => ['access' => ['admin' => true]]])
        ->assertOk()->assertJsonPath('profile.description', 'Local server')->assertJsonPath('profile.rabbit_private_queue', true)
        ->assertJsonMissingPath('profile.bootstrap.access');
    $this->patchJson($profile, ['vpn_memberships' => ['other-vpn']])->assertForbidden();
    $this->withToken('operator')->patchJson($profile, ['vpn_memberships' => ['dev-private']])
        ->assertOk()->assertJsonPath('profile.vpn_memberships', ['dev-private']);
    $this->getJson($profile)->assertOk()->assertJsonPath('profile.public_key', $public);

    DB::usingConnection('AuthConnection', function (): void {
        DB::connection()->getSchemaBuilder()->create('AttachableData', function (Blueprint $table): void {
            $table->string('AttachableDataName', 64)->primary();
            $table->string('AttachableForType');
            $table->string('AccessType');
            $table->string('AuthenticationType');
            $table->string('MultiFactorAuthenticationType');
            $table->string('AuthenticationAndOrApprovalOn')->nullable();
            $table->timestamp('CreatedAt')->useCurrent();
            $table->timestamp('UpdatedAt')->useCurrent();
        });
        (require database_path('migrations/AuthConnection/2026_05_18_230616_create_attached_data_table.php'))->up();
    });
    foreach (['visible-test' => 'NeedsAuthentication', 'blocked-test' => 'NoAccess'] as $name => $access) {
        AttachableData::factory()->forServer()->create([
            'AttachableDataName' => $name,
            'AccessType' => $access,
            'AuthenticationType' => 'NoAuthenticationNeeded',
            'MultiFactorAuthenticationType' => 'NoMultiFactorAuthenticationNeeded',
        ]);
        Server::query()->findOrFail($applicationId)->attachedData()->create([
            'AttachedDataType' => $name,
            'AttachedData' => $name.' value',
        ]);
    }
    $this->getJson($profile.'/attachments')->assertOk()->assertJsonCount(1, 'data')
        ->assertJsonPath('data.0.AttachedData', 'visible-test value');
    $this->withToken('owner')->getJson($base.'/'.$foreign->getKey().'/attachments')->assertNotFound();

    $hosted = ['service' => 'novagatewayservice', 'shard_id' => 'infra.gateway-test', 'public_key' => $public, 'active' => true];
    $this->postJson($base.'/hosted', $hosted)->assertForbidden();
    $this->withToken('operator')->getJson($base.'?search=other-service')
        ->assertOk()->assertJsonPath('manage_hosted', true)->assertJsonPath('data.0.application_id', $foreign->getKey());
    $this->patchJson($base.'/'.$foreign->getKey(), ['description' => 'Updated by platform admin'])
        ->assertOk()->assertJsonPath('profile.description', 'Updated by platform admin');
    $created = $this->postJson($base.'/hosted', $hosted)->assertCreated()
        ->assertJsonPath('profile.service', 'novagatewayservice')->assertJsonPath('profile.vpn_access', 'private')
        ->json('profile.application_id');
    $this->postJson($base.'/hosted', [...$hosted, 'shard_id' => 'infra.duplicate-gateway'])->assertConflict();
    $this->getJson($base.'?search=novagatewayservice')->assertOk()->assertJsonPath('data.0.application_id', $created);
    $this->withToken('owner')->getJson($base.'/'.$created)->assertNotFound();
});

test('manages OAuth clients separately from server profiles using platform admin access', function () {
    $admin = networkApplicationOwner();
    $platformRole = NetworkApplicationOwnership::PLATFORM_ADMIN;
    Role::query()->create(['RoleIdentifier' => $platformRole]);
    $admin->authenticatable->roles()->attach($platformRole, ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('owner')->andReturn(networkApplicationOwnerPayload($admin));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(array_replace(
        networkApplicationOwnerPayload($admin), ['Roles' => [$platformRole]],
    ));

    $base = '/api/v1/oauth-management/clients';
    $input = ['name' => 'Test OAuth integration', 'scopes' => ['test.read'], 'audiences' => ['test.api'],
        'ttl_seconds' => 300, 'client_secret' => str_repeat('x', 48)];
    $this->withToken('owner')->getJson($base)->assertForbidden();
    $this->postJson($base, $input)->assertForbidden();

    $created = $this->withToken('admin')->postJson($base, $input)->assertCreated()
        ->assertJsonMissingPath('client.client_secret')->assertJsonMissingPath('client.ClientSecretHash');
    $id = $created->json('client.client_id');
    $path = $base.'/'.$id;
    $this->getJson($base.'?search=integration')->assertOk()->assertJsonPath('data.0.client_id', $id);
    $this->getJson('/api/v1/network-admin/server-profiles?search='.$id)->assertOk()->assertJsonCount(0, 'data');

    IssuedToken::query()->create(['IssuedTokenJTI' => 'oauth-management-fixture',
        'TokenPayload' => json_encode(['client_id' => $id]), 'IssuedToAuthenticatable' => $admin->getKey(),
        'TokenExpiry' => now()->addMinutes(5), 'TokenState' => 'Active']);
    $this->patchJson($path, ['scopes' => ['test.write']])->assertOk()->assertJsonPath('client.scopes', ['test.write']);
    expect(IssuedToken::query()->findOrFail('oauth-management-fixture')->TokenState)->toBe('Revoked');
    $this->getJson($path)->assertOk()->assertJsonPath('client.active', true);
    $this->deleteJson($path)->assertOk();
    $this->getJson($path)->assertNotFound();
    expect(Authenticatable::withTrashed()->findOrFail($id)->trashed())->toBeTrue();
});

test('scopes developer clients by live owner, exact grants and deployment', function () {
    $role = DeveloperAccess::DEVELOPER;
    Role::query()->create(['RoleIdentifier' => $role]);
    $tokens = $this->mock(BearerTokenService::class);
    $id = 'com.epicnova.auth.oauth-management.clients.update';
    $permissions = [$id.'_X', $id.'.client_R', $id.'.client.name_R', $id.'.name_W', $id.'.client_secret_W'];
    $context = ['Network' => 'net', 'Environment' => 'staging', 'Deployment' => 'blue'];
    foreach (['one', 'two'] as $name) {
        $account = networkApplicationOwner(false);
        $account->authenticatable->roles()->attach($role, ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with($name)->andReturn(array_replace(networkApplicationOwnerPayload($account), $context, ['Roles' => [$role], 'Permissions' => $permissions]));
        $accounts[$name] = $account;
    }
    $base = '/api/v1/oauth-management/clients';
    $input = ['name' => 'Private project', 'audiences' => ['nova.apps'], 'scopes' => ['com.epicnova.apps.read'], 'client_secret' => str_repeat('x', 40), 'ttl_seconds' => 300];
    $this->withToken('one')->postJson($base, array_replace($input, ['scopes' => ['portal.network.read']]))->assertForbidden();
    $client = $this->postJson($base, $input)->assertCreated()->json('client.client_id');
    $path = $base.'/'.$client;
    $this->withToken('two')->getJson($base)->assertJsonCount(0, 'data');
    $this->getJson($path)->assertNotFound();
    $this->patchJson($path, ['active' => false])->assertNotFound();
    $this->deleteJson($path)->assertNotFound();
    $this->withToken('one')->patchJson($path, ['audiences' => ['admin']])->assertForbidden();
    $policy = $context + ['role' => $role, 'resource' => $client, 'parameter' => 'client', 'permissions' => $permissions];
    config(['developer.field_policies' => [$id => [$policy]]]);
    $this->patchJson($path, ['name' => 'Changed'])->assertOk()->assertExactJson(['client' => ['name' => 'Changed']]);
    $this->patchJson($path, ['client_secret' => str_repeat('z', 40)])->assertForbidden();
    config(['developer.field_policies' => [$id => [array_replace($policy, ['Environment' => 'production'])]]]);
    $this->patchJson($path, ['name' => 'Denied'])->assertForbidden();
    $accounts['one']->authenticatable->roles()->detach($role);
    $this->getJson($path)->assertForbidden();
    expect(DeveloperAccess::permitsIssue(OAuthClient::find($client)))->toBeFalse();
});

test('maps invokable controllers and explicit field modes without assigning grants', function () {
    $catalogue = app(ControllerCatalogue::class);
    $permissions = $catalogue->permissions();
    expect(count($catalogue->entries()))->toBeGreaterThan(200)
        ->and($permissions)->toHaveKey('com.epicnova.auth.oauth-management.clients.update.client_secret_WX');
    foreach (FieldAccess::MODES as $mode) {
        expect(FieldAccess::allows(['key_'.$mode], 'key', $mode))->toBeTrue();
    }
    $this->artisan('auth:permissions')->assertSuccessful();
});

test('returns only audit metadata and distinct accounts with active access sessions', function () {
    $actor = networkApplicationOwner();
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('operator')->andReturn(networkApplicationOwnerPayload($actor) + ['Permissions' => ['Auth.Session.Manage']]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('observer')->andReturn(networkApplicationOwnerPayload($actor));
    foreach (['a', 'b'] as $jti) {
        IssuedToken::query()->create(['IssuedTokenJTI' => $jti, 'IssuedToAuthenticatable' => $actor->getKey(), 'TokenPayload' => '{}', 'TokenType' => 'Access', 'TokenState' => 'Active', 'TokenExpiry' => now()->addMinute()]);
    }
    AuthenticatableUpdateLog::query()->create(['AuthenticatableUpdateLogIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $actor->getKey(), 'UpdateMadeBy' => $actor->getKey(), 'UpdatedTable' => 'Test', 'UpdatedField' => 'Test', 'NewValue' => 'never return', 'bAreValuesSecret' => true]);
    $url = '/api/v1/authentication/lookup-update-logs';
    $this->withToken('observer')->getJson($url)->assertForbidden();
    $this->withToken('operator')->getJson($url)->assertOk()->assertJsonPath('accounts_with_sessions', 1)
        ->assertJsonPath('update_logs.0.UpdatedTable', 'Test')->assertJsonMissingPath('update_logs.0.NewValue');
});
