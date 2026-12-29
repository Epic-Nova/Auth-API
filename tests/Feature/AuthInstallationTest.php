<?php

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\AuthenticationProviderParameter;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\AttachmentAccess;
use App\Services\Authentication\DeploymentPolicy;
use App\Services\Authentication\ProviderContractRelease;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\ServerWorkloadPrivileges;
use Database\Seeders\VpnProfileDefinitionSeeder;
use Illuminate\Database\Schema\Grammars\SQLiteGrammar;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Fluent;
use Illuminate\Support\Str;

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'infrastructure.auth_shard_identifier' => 'infra.auth-api',
        'infrastructure.auth_identity_uuid' => (string) Str::uuid(),
        'infrastructure.auth_profile_key_file' => null,
        'infrastructure.demo_workload_access' => false,
        'infrastructure.gateway_access.environment.development.Roles' => ['operator.tester'],
        'infrastructure.gateway_access.deployment.testing.Permissions' => ['operator.approved'],
        'authentication-providers.hosted_packages' => ProviderContractRelease::read(base_path('tests/Fixtures/hosted-provider-contracts.json')),
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    $auth = DB::connection('AuthConnection');
    // Keep the entire MariaDB migration chain in the test. SQLite stores SET values as text.
    $auth->setSchemaGrammar(new class($auth) extends SQLiteGrammar
    {
        protected function typeSet(Fluent $column): string
        {
            return 'text';
        }
    });
});

test('Composer setup generates the application key once and preserves it on subsequent installs', function (): void {
    $file = tempnam(sys_get_temp_dir(), 'auth-setup-');
    file_put_contents($file, "APP_KEY=\n");
    app()->useEnvironmentPath(dirname($file))->loadEnvironmentFrom(basename($file));
    config(['app.key' => '']);

    try {
        $this->artisan('infra:install-auth', ['--generate-missing-key' => true])->assertSuccessful();
        $key = config('app.key');
        expect($key)->toStartWith('base64:');
        $this->artisan('infra:install-auth', ['--generate-missing-key' => true])->assertSuccessful();
        expect(config('app.key'))->toBe($key)
            ->and(file_get_contents($file))->toBe('APP_KEY='.$key.PHP_EOL);
    } finally {
        unlink($file);
    }
});

test('the VPN profile seed reserves a private Account definition and refuses changes to its protections', function (): void {
    $this->artisan('infra:install-auth')->assertSuccessful();
    $definition = AttachableData::query()->findOrFail('auth.credential.vpn-profile-v1');
    expect($definition->AttachableDataCategory)->toBe('VPN Profiles')
        ->and($definition->AttachableForType)->toBe('Account')
        ->and($definition->bCanHaveMultiple)->toBeTrue()
        ->and($definition->AccessType)->toBe('NoAccess')
        ->and($definition->AuthenticationType)->toBe('NeedsAuthentication')
        ->and($definition->MultiFactorAuthenticationType)->toBe('ForceMultiFactor')
        ->and($definition->MaxAllowedCharacters)->toBe(65536)
        ->and($definition->attachedData()->count())->toBe(0)
        ->and($definition->temporarilyAttachedData()->count())->toBe(0);

    $manager = ['Roles' => ['TrustedApplicationsOnly'], 'Permissions' => ['AttachableData.Manage']];
    expect(app(AttachmentAccess::class)->definitions($manager, metadata: true)->find($definition->getKey()))->toBeNull();
    $this->getJson('/api/v1/attachable-data/lookup?AttachableDataName='.$definition->getKey())->assertNotFound();

    $definition->update(['AttachableDataDescription' => 'Operator description']);
    $this->seed(VpnProfileDefinitionSeeder::class);
    expect($definition->refresh()->AttachableDataDescription)->toBe('Operator description');
    foreach (['AccessType' => 'PublicAvailable', 'MultiFactorAuthenticationType' => 'UseMultiFactorIfAvailable',
        'AuthenticationType' => 'NoAuthenticationNeeded', 'MaxAllowedCharacters' => 999999] as $field => $value) {
        $original = $definition->getAttribute($field);
        $definition->update([$field => $value]);
        expect(fn () => app(VpnProfileDefinitionSeeder::class)->run())->toThrow(DomainException::class, 'auth.credential.vpn-profile-v1')
            ->and($definition->refresh()->getAttribute($field))->toBe($value);
        $definition->update([$field => $original]);
    }
});

test('the Auth installer migrates both connections and seeds definitions without provisioning identities', function (): void {
    $this->artisan('infra:install-auth')->assertSuccessful();
    expect(Schema::connection('AuthConnection')->hasTable('Shards'))->toBeFalse()
        ->and(Schema::connection('RestrictionsConnection')->hasTable('Accounts'))->toBeFalse()
        ->and(Authenticatable::query()->count())->toBe(0)
        ->and(Shard::query()->count())->toBe(0)
        ->and(Scope::query()->count())->toBe(0)
        ->and(Role::query()->find('operator.tester'))->not->toBeNull()
        ->and(Permission::query()->find('operator.approved'))->not->toBeNull()
        ->and(Permission::query()->find(DeploymentPolicy::BYPASS))->not->toBeNull();

    foreach (DeploymentPolicy::ENVIRONMENTS as $environment) {
        expect(Permission::query()->find('com.epicnova.permissions.environments.'.$environment))->not->toBeNull();
    }
    foreach (DeploymentPolicy::DEPLOYMENTS as $deployment) {
        expect(Permission::query()->find('com.epicnova.permissions.deployments.'.$deployment))->not->toBeNull();
    }
    foreach (['sessions', 'cache', 'cache_locks', 'jobs', 'job_batches', 'failed_jobs'] as $table) {
        expect(Schema::connection('AuthConnection')->hasTable($table))->toBeTrue();
    }
    Cache::store('database')->put('bootstrap', 'active', 60);
    $this->artisan('infra:install-auth', ['--with-profile' => true])->assertExitCode(2);
    expect(Cache::store('database')->get('bootstrap'))->toBe('active')
        ->and(Authenticatable::query()->count())->toBe(0);
});

test('the configured workload gets only its audience and repeated setup preserves operator policy', function (): void {
    $file = tempnam(sys_get_temp_dir(), 'auth-profile-');
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    file_put_contents($file, openssl_pkey_get_details($key)['key']);
    config(['infrastructure.auth_profile_key_file' => $file]);

    try {
        $this->artisan('infra:install-auth', ['--with-profile' => true])->assertSuccessful();
        $shard = Shard::query()->sole();
        $identity = Authenticatable::query()->sole();
        $publication = app(EndpointSchemaPublication::class)->publishedSchema();
        $privileges = ServerWorkloadPrivileges::resolve($identity);
        expect($shard->InfrastructureVpnAccess)->toBe(ShardVpnAccess::PrivateNetwork)
            ->and($shard->publicRoutePrefix())->toBe('auth')
            ->and($shard->ServerAuthenticatableIdentifier)->toBe($identity->getKey())
            ->and($privileges['aud'])->toBe([$shard->getKey()])
            ->and($privileges['Scopes'])->toBe([])
            ->and($privileges['Permissions'])->toBe([])
            ->and($publication['operations'])->toEqual(EndpointSchemaManifest::contracts());

        foreach (InfrastructureAccessRequest::CAPABILITIES as $scope) {
            expect(Scope::query()->findOrFail($scope)->ScopeShard)->toBe($shard->getKey());
        }
        $permission = Permission::query()->findOrFail('com.epicnova.permissions.shards.infra.auth-api');
        $permission->update(['bIsActive' => false, 'PermissionDescription' => 'Operator policy']);
        $scope = Scope::query()->findOrFail('portal.network.read');
        $scope->update(['bIsActive' => false, 'ScopeDescription' => 'Operator scope']);
        $shard->forceFill(['InfrastructureVpnAccess' => ShardVpnAccess::BothNetworks, 'bInfrastructureRabbitPublicInbox' => false])->save();
        $field = AttachableData::query()->findOrFail('auth.billing-address.last-name');
        $field->update(['AccessType' => 'NoAccess', 'AttachableDataDescription' => 'Private field']);

        $this->artisan('infra:install-auth', ['--with-profile' => true])->assertSuccessful();

        expect($permission->refresh()->bIsActive)->toBeFalse()
            ->and($permission->PermissionDescription)->toBe('Operator policy')
            ->and($scope->refresh()->bIsActive)->toBeFalse()
            ->and($scope->ScopeDescription)->toBe('Operator scope')
            ->and($shard->refresh()->InfrastructureVpnAccess)->toBe(ShardVpnAccess::BothNetworks)
            ->and($shard->bInfrastructureRabbitPublicInbox)->toBeFalse()
            ->and($field->refresh()->AccessType)->toBe('NoAccess')
            ->and($field->AttachableDataDescription)->toBe('Private field')
            ->and(app(EndpointSchemaPublication::class)->publishedSchema()['generation'])->toBe($publication['generation'])
            ->and(AuthenticationProvider::query()->count())->toBe(2)
            ->and(AuthenticationProviderParameter::query()->count())->toBe(2)
            ->and(Authenticatable::query()->count())->toBe(1)
            ->and(Account::query()->count())->toBe(0)
            ->and(OAuthClient::query()->count())->toBe(0)
            ->and(AuthenticatablePermissionReference::query()->count())->toBe(0)
            ->and(AuthenticatableRoleReference::query()->sole()->AuthenticatableIdentifier)->toBe($identity->getKey());

        AuthenticatableRoleReference::query()->create([
            'AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => (string) Str::uuid(),
            'RoleIdentifier' => 'com.epicnova.roles.infrastructure-auth-api',
        ]);
        $this->artisan('infra:install-auth', ['--with-profile' => true])->assertFailed();
    } finally {
        unlink($file);
    }
});
