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
use App\Services\Authentication\NovaVerseTeam;
use App\Services\Authentication\OwnerReservation;
use App\Services\Authentication\ProviderContractRelease;
use App\Services\Authentication\RegistrationProvider;
use App\Services\BearerTokenService;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\ServerWorkloadPrivileges;
use Database\Seeders\VpnProfileDefinitionSeeder;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Schema\Grammars\SQLiteGrammar;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Fluent;
use Illuminate\Support\Str;
use Symfony\Component\Console\Tester\CommandTester;

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'infrastructure.auth_shard_identifier' => 'infra.auth-api',
        'infrastructure.auth_identity_uuid' => (string) Str::uuid(),
        'infrastructure.auth_profile_key_file' => null,
        'infrastructure.storage_profile_key_file' => null,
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

test('only a reserved owner can finish the initial network administrator login', function (): void {
    $id = (string) Str::uuid();
    $account = (string) Str::uuid();
    $secret = Str::random(43);
    $email = 'owner@example.test';
    $paths = [];
    foreach (['INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE' => $id, 'INFRA_PORTAL_NOVA_ID_CLIENT_SECRET_FILE' => $secret] as $name => $value) {
        $paths[$name] = tempnam(sys_get_temp_dir(), 'reservation-');
        file_put_contents($paths[$name], $value);
        putenv($name.'='.$paths[$name]);
    }
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'authentication-providers.providers' => array_map(fn ($package) => $package['contract'], config('authentication-providers.hosted_packages')),
        'authentication-providers.gateway.origin' => 'https://gateway.fixture',
        'authentication-providers.gateway.token_file' => $paths['INFRA_PORTAL_NOVA_ID_CLIENT_SECRET_FILE'],
    ]);
    try {
        $this->artisan('infra:install-auth')->assertSuccessful();
        $this->artisan('infra:seed-portal-nova-id-client')->assertSuccessful();
        $check = '/api/v1/authentication/reservations/check';
        $claim = '/api/v1/authentication/reservations/claim';
        $client = ['client_id' => $id, 'client_secret' => $secret, 'identifier' => $email];
        $this->postJson($check, ['client_secret' => Str::random(43)] + $client)->assertForbidden();
        $this->postJson($check, $client)->assertOk()->assertExactJson(['reserved' => false]);
        $tester = new CommandTester(app(Kernel::class)->all()['infra:reserve-owner']);
        $tester->setInputs([$email]);
        expect($tester->execute(['--network' => 'infra.auth-api', '--account' => $account]))->toBe(0);
        $initial = trim($tester->getDisplay());
        expect($initial)->toMatch('/^\d{10}$/D');
        expect(Account::count())->toBe(0)->and(AuthenticatableRoleReference::count())->toBe(0);
        $this->postJson($check, $client)->assertOk()->assertExactJson(['reserved' => true]);
        $service = app(OwnerReservation::class);
        expect(fn () => $service->reserve('infra.auth-api', (string) Str::uuid(), $email))->toThrow(RuntimeException::class);
        expect(fn () => $service->reserve('infra.auth-api', $account, 'other@example.test'))->toThrow(RuntimeException::class);
        $password = 'fixture-password-only';
        $service->reserve('infra.auth-api', $account, $email);
        for ($i = 0; $i < 5; $i++) {
            $this->postJson($claim, $client + ['code' => $initial, 'password' => $password])->assertUnprocessable();
        }
        expect($service->available($email))->toBeFalse();
        $service->reserve('infra.auth-api', $account, $email);
        $this->travel(31)->minutes();
        expect($service->available($email))->toBeFalse();
        $this->travelBack();
        $code = $service->reserve('infra.auth-api', $account, $email);
        $payload = $client + ['code' => $code, 'password' => $password];
        $this->postJson($claim, ['identifier' => 'other@example.test'] + $payload)->assertUnprocessable();
        Http::fake([
            'https://gateway.fixture/providers/v1/action' => fn ($request) => Http::response(match ($request['action']) {
                'credential.prepare' => ['valid' => true, 'replacement_document' => '{"fixture":"credential"}'],
            }),
            'https://gateway.fixture/providers/v1/verify' => fn ($request) => Http::response([
                'verified' => $request['fields']['credential_document'] === '{"fixture":"credential"}' && $request['fields']['password'] === $password,
                'replacement_document' => null,
            ]),
        ]);
        $this->postJson($claim, $payload)->assertOk()->assertExactJson(['claimed' => true]);
        $this->postJson($claim, $payload)->assertUnprocessable();
        expect($service->available($email))->toBeFalse();
        expect(fn () => $service->reserve('infra.auth-api', $account, $email))->toThrow(RuntimeException::class);
        expect(Account::sole()->getKey())->toBe($account)
            ->and(AuthenticatableRoleReference::sole()->RoleIdentifier)->toBe('com.epicnova.roles.network-administrator')
            ->and(DB::connection('AuthConnection')->table('OwnerReservations')->sole()->CodeMac)->toBeNull();
        $challenge = $this->postJson('/api/v1/authentication/challenges', [
            'client_id' => $id, 'identifier' => $email, 'provider_id' => 'com.epicnova.authentication_provider.password',
        ])->assertCreated()->json();
        $this->postJson('/api/v1/authentication/challenges/'.$challenge['challenge_id'].'/steps/password', [
            'client_id' => $id, 'submission_nonce' => $challenge['submission_nonce'], 'fields' => ['password' => $password],
        ])->assertOk()->assertJsonPath('status', 'complete');

        $this->travel(2)->minutes(); // A later Portal session has a fresh activation throttle window.
        $input = ['--account' => $account];
        if (getenv('NOVA_REGISTRATION_TEST_PHP')) {
            config(['infrastructure.registration_php' => getenv('NOVA_REGISTRATION_TEST_PHP')]);
        }
        if (! getenv('NOVA_REGISTRATION_PROVIDER')) {
            $registration = $this->mock(RegistrationProvider::class);
            $registration->shouldReceive('installed')->andReturnTrue();
            $registration->shouldReceive('issue')->andReturnUsing(function (string $binding): array {
                $code = sprintf('%010d', random_int(0, 9999999999));

                return ['attempts' => 5, 'expires_at' => time() + 1800, 'code' => $code, 'replacement_document' => hash('sha256', $binding.$code)];
            });
            $registration->shouldReceive('verify')->andReturnUsing(fn ($binding, $document, $code) => hash_equals($document, hash('sha256', $binding.$code)));
        }
        $file = tempnam(sys_get_temp_dir(), 'auth-profile-');
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        file_put_contents($file, openssl_pkey_get_details($key)['key']);
        config(['infrastructure.auth_profile_key_file' => $file]);
        try {
            $this->artisan('infra:install-auth', ['--with-profile' => true])->assertSuccessful();
        } finally {
            unlink($file);
        }
        $this->artisan('auth:permissions --sync')->assertSuccessful();
        $this->artisan('nova:publish-api-schema')->assertSuccessful();
        $this->artisan('infra:owner-menus', $input)->expectsOutput('Session management: not granted')->assertSuccessful();
        $this->artisan('infra:owner-menus', $input + ['--grant-session-management' => true])->assertFailed();
        $this->artisan('infra:owner-menus', $input + ['--grant-data-management' => true])->assertFailed();
        expect(AuthenticatableRoleReference::where('AuthenticatableIdentifier', $account)->count())->toBe(1);
        $this->artisan('infra:owner-menus', ['--account' => (string) Str::uuid(), '--grant-platform-admin' => true])->assertFailed();
        $tokens = $this->mock(BearerTokenService::class);
        $claims = ['jti' => 'portal', 'sub' => ['account_id:'.$account, 'authenticatable_id:'.$account],
            'Roles' => ['com.epicnova.roles.network-administrator'], 'Permissions' => []];
        $tokens->shouldReceive('resolvePayloadFromBearer')->with('network')->andReturn($claims);
        $admin = $claims;
        $admin['Roles'][] = 'com.epicnova.roles.admin';
        $tokens->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn($admin);
        $path = '/api/v1/account-invitations';
        $discovery = '/api/v1/discovery/endpoints?per_page=50';
        $this->withToken('network')->getJson('/api/v1/network-admin/server-profiles?search=auth-api')
            ->assertOk()->assertJsonPath('data.0.application_id', config('infrastructure.auth_identity_uuid'));
        $this->withToken('network')->getJson($path)->assertForbidden();
        $this->getJson($discovery)->assertOk()->assertJsonPath('dashboard_access', 'network-admin')->assertJsonMissing(['id' => 'invitations']);
        $this->withToken('admin')->getJson($path)->assertForbidden();
        $this->artisan('infra:owner-menus', $input + ['--grant-platform-admin' => true])->assertSuccessful();
        $this->artisan('infra:owner-menus', $input + ['--grant-platform-admin' => true])->assertSuccessful();
        expect(AuthenticatableRoleReference::where('AuthenticatableIdentifier', $account)->count())->toBe(2);
        $this->getJson($discovery)->assertOk()->assertJsonPath('dashboard_access', 'platform-admin')
            ->assertJsonFragment(['id' => 'invitations'])->assertJsonFragment(['operation' => 'accounts.invitations.issue']);
        $this->artisan('infra:owner-menus', $input + ['--grant-session-management' => true, '--grant-data-management' => true])->assertFailed();
        $this->artisan('infra:owner-menus', $input + ['--grant-session-management' => true])
            ->expectsOutput('Session management: granted')->expectsOutput('Data management: not granted')->assertSuccessful();
        foreach ([1, 2] as $attempt) {
            $this->artisan('infra:owner-menus', $input + ['--grant-data-management' => true])
                ->expectsOutput('Data management: granted')->assertSuccessful();
        }
        expect(AuthenticatablePermissionReference::where('AuthenticatableIdentifier', $account)->count())->toBe(2)
            ->and(AuthenticatableRoleReference::where('AuthenticatableIdentifier', $account)->count())->toBe(3);
        $invite = ['email' => 'teammate@example.test', 'roles' => ['com.epicnova.roles.employee', 'com.epicnova.roles.developer']];
        $this->postJson($path, ['roles' => ['com.epicnova.roles.admin']] + $invite)->assertUnprocessable();
        $this->postJson($path, ['email' => $email] + $invite)->assertConflict();
        $issued = $this->postJson($path, $invite)->assertCreated()->json();
        $this->postJson($path, $invite)->assertConflict();
        $listing = $this->getJson($path)->assertOk()->assertJsonPath('invitations.0.email', $invite['email']);
        expect($issued['code'])->toMatch('/^\d{10}$/D')
            ->and($listing->getContent())->not->toContain($issued['code'])
            ->and(DB::connection('AuthConnection')->table('AccountInvitations')->sole()->Credential)->not->toContain($issued['code'])
            ->and(Account::count())->toBe(1)->and(AuthenticatableRoleReference::where('AuthenticatableIdentifier', $issued['id'])->count())->toBe(0);
        $replace = $invite + ['replace' => $issued['id']];
        $second = $this->postJson($path, $replace)->assertCreated()->json();
        $claimData = ['identifier' => $invite['email'], 'password' => $password] + $client;
        $this->withoutToken()->postJson($check, $claimData)->assertOk()->assertJsonPath('reserved', true);
        $this->postJson($claim, $claimData + ['code' => $issued['code']])->assertUnprocessable();
        $this->withToken('admin')->deleteJson($path.'/'.$issued['id'])->assertOk();
        $this->withoutToken()->postJson($claim, $claimData + ['code' => $second['code']])->assertUnprocessable();
        $fresh = $this->withToken('admin')->postJson($path, $replace)->assertCreated()->json();
        $activation = $claimData + ['code' => $fresh['code']];
        $this->withoutToken()->postJson($claim, $activation)->assertOk()->assertJsonPath('claimed', true);
        $this->postJson($claim, $activation)->assertUnprocessable();
        expect(AuthenticatableRoleReference::where('AuthenticatableIdentifier', $issued['id'])->pluck('RoleIdentifier')->all())
            ->toEqualCanonicalizing($invite['roles'])
            ->and(DB::connection('AuthConnection')->table('AccountInvitations')->count())->toBe(0)
            ->and(Account::count())->toBe(2);
        $this->withToken('admin')->postJson($path, $replace)->assertConflict();
        $newEmail = 'outside@example.test';
        $ticket = $this->postJson($path, ['email' => $newEmail, 'roles' => []])->assertCreated()->json();
        $site = (string) Str::uuid();
        OAuthClient::query()->create([
            'OAuthClientIdentifier' => $site, 'ClientName' => 'NovaVerse fixture',
            'ClientSecretHash' => bcrypt('website-test'), 'AllowedScopes' => [],
            'AllowedAudiences' => [], 'IsActive' => true,
        ]);
        $external = '/api/v1/internal/novaverse/invitations/claim';
        $args = ['identifier' => $newEmail, 'code' => $ticket['code'], 'password' => $password];
        $this->withoutToken()->withBasicAuth($site, 'website-test')->postJson($external, $args)->assertForbidden();
        config(['services.novaverse_registration_client' => $site]);
        $this->withBasicAuth($site, 'website-test')->postJson($external, $args)
            ->assertOk()->assertExactJson(['claimed' => true]);
        $this->postJson($external, $args)->assertUnprocessable();
        $this->postJson($claim, $args)->assertForbidden();

        $proof = NovaVerseTeam::issue(OAuthClient::findOrFail($site), $account);
        $endpoint = '/api/v1/internal/novaverse/team/access';
        $input = ['ticket' => $proof, 'subject' => $account];
        $this->withBasicAuth($site, 'wrong')->postJson($endpoint, $input)->assertForbidden();
        $this->withBasicAuth($site, 'website-test')->postJson($endpoint, $input)
            ->assertExactJson(['dashboard' => true, 'download' => true, 'recent' => true]);
        $this->postJson($endpoint, ['subject' => $issued['id']] + $input)->assertJsonPath('dashboard', false);
        $this->travel(10)->minutes();
        $this->postJson($endpoint, $input)->assertJsonPath('recent', false);
        Permission::whereKey(NovaVerseTeam::DOWNLOAD)->update(['bIsActive' => false]);
        $this->postJson($endpoint, $input)->assertJsonPath('download', false)->assertJsonPath('dashboard', true);
        Permission::whereKey(NovaVerseTeam::DASHBOARD)->update(['bIsActive' => false]);
        $this->postJson($endpoint, $input)->assertJsonPath('dashboard', false);
    } finally {
        foreach ($paths as $name => $file) {
            putenv($name);
            unlink($file);
        }
    }
});

test('team grants seed once for staff and never restore a withdrawn assignment', function (): void {
    $this->artisan('infra:install-auth')->assertSuccessful();
    $grants = DB::connection('RestrictionsConnection')->table('RolePermissionReferences')
        ->where('PermissionIdentifier', NovaVerseTeam::DASHBOARD);
    $roles = $grants->pluck('RoleIdentifier')->all();
    $downloads = DB::connection('RestrictionsConnection')->table('RolePermissionReferences')
        ->where('PermissionIdentifier', NovaVerseTeam::DOWNLOAD)->pluck('RoleIdentifier')->all();
    expect($roles)->toHaveCount(17)->toEqualCanonicalizing($downloads)
        ->toContain('com.epicnova.roles.employee', 'com.epicnova.roles.network-administrator')
        ->not->toContain('com.epicnova.roles.developer', 'com.epicnova.roles.trusted-developer',
            'com.epicnova.roles.auditor', 'com.epicnova.roles.partner', 'com.epicnova.roles.contractor');
    $grants->where('RoleIdentifier', 'com.epicnova.roles.employee')->delete();
    app(\Database\Seeders\NovaVerseTeamSeeder::class)->run();
    expect($grants->count())->toBe(0);
});

test('NovaVerse stores immutable private inbox records per active confidential client', function (): void {
    $this->artisan('infra:install-auth')->assertSuccessful();
    $route = '/api/v1/internal/novaverse/inbox/attachments/';
    $client = (string) Str::uuid();
    $other = (string) Str::uuid();
    foreach ([$client, $other] as $id) {
        OAuthClient::query()->create([
            'OAuthClientIdentifier' => $id,
            'ClientName' => 'NovaVerse '.$id,
            'ClientSecretHash' => bcrypt('fixture-password'),
            'AllowedScopes' => [],
            'AllowedAudiences' => [],
            'IsActive' => true,
        ]);
    }

    $this->withBasicAuth($client, 'fixture-password');
    $entries = collect(['message', 'message', 'reply'])->map(fn ($kind) => [
        'id' => strtolower((string) Str::ulid()), 'kind' => $kind, 'value' => Crypt::encryptString('example content'),
    ])->all();
    $lookup = ['entries' => array_map(fn ($entry) => ['id' => $entry['id'], 'kind' => $entry['kind']], $entries)];

    $this->postJson($route.'read', $lookup)->assertUnauthorized();
    config(['services.novaverse_inbox_clients' => [$client, $other]]);
    $this->withBasicAuth($client, 'incorrect')->postJson($route.'store', compact('entries'))->assertUnauthorized();
    $this->withBasicAuth($client, 'fixture-password')->postJson($route.'store', ['entries' => [
        array_replace($entries[0], ['value' => 'plain text']),
    ]])->assertUnprocessable();
    $this->postJson($route.'store', compact('entries'))->assertOk()->assertExactJson(compact('entries'));
    $this->postJson($route.'store', compact('entries'))->assertOk();
    $this->postJson($route.'read', $lookup)->assertOk()->assertExactJson(compact('entries'))
        ->assertHeader('Cache-Control', 'no-store, private');

    $this->postJson($route.'store', ['entries' => [
        array_replace($entries[0], ['value' => $entries[1]['value']]),
    ]])->assertConflict();
    $this->withBasicAuth($other, 'fixture-password')->postJson($route.'read', $lookup)->assertExactJson(['entries' => []]);
    $this->postJson($route.'store', compact('entries'))->assertConflict();
    OAuthClient::query()->whereKey($other)->update(['IsActive' => false]);
    $this->postJson($route.'read', $lookup)->assertUnauthorized();

    $definition = AttachableData::query()->findOrFail(AttachableData::INBOX_MESSAGE);
    expect($definition->attachedData()->count())->toBe(2)
        ->and($definition->attachedData()->first()->attachedOn?->getKey())->toBe($client)
        ->and(AttachableData::query()->generic()->find($definition->getKey()))->toBeNull();
    $this->getJson('/api/v1/attachable-data/lookup?AttachableDataName='.$definition->getKey())->assertNotFound();
});

test('the base seed registers private Auth and Storage profiles and only the activated owner may manage them', function (): void {
    $actor = (string) Str::uuid();
    $auth = config('infrastructure.auth_identity_uuid');
    $storage = (string) Str::uuid();
    $files = [];
    foreach (['auth', 'storage'] as $name) {
        $files[$name] = tempnam(sys_get_temp_dir(), 'api-profile-');
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        file_put_contents($files[$name], openssl_pkey_get_details($key)['key']);
    }
    $files['gateway'] = tempnam(sys_get_temp_dir(), 'provider-');
    file_put_contents($files['gateway'], Str::random(43));
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'infrastructure.auth_profile_key_file' => $files['auth'],
        'infrastructure.storage_profile_key_file' => $files['storage'],
        'infrastructure.storage_catalog_shard' => 'infra.storage-api',
        'infrastructure.storage_catalog_application_uuid' => $storage,
        'authentication-providers.providers' => array_map(fn ($package) => $package['contract'], config('authentication-providers.hosted_packages')),
        'authentication-providers.gateway.origin' => 'https://gateway.fixture',
        'authentication-providers.gateway.token_file' => $files['gateway'],
    ]);
    try {
        $this->artisan('infra:install-auth')->assertSuccessful();
        $this->artisan('db:seed')->assertSuccessful();
        $owner = app(OwnerReservation::class);
        $email = 'owner@example.test';
        $code = $owner->reserve('infra.auth-api', $actor, $email);
        $repair = ['--reconcile-owner' => true];
        $this->artisan('infra:seed-auth', $repair)->assertSuccessful();
        $apps = Authenticatable::query()->where('AuthenticatableType', 'Application');
        $storageProfile = Shard::query()->findOrFail('infra.storage-api');
        expect($apps->count())->toBe(2)
            ->and((clone $apps)->whereNotNull('ApplicationOwnerAccountIdentifier')->count())->toBe(0)
            ->and(Shard::query()->count())->toBe(2)
            ->and($storageProfile->ServerAuthenticatableIdentifier)->toBe($storage)
            ->and($storageProfile->InfrastructureBootstrap)->toBe(['service' => 'storage-api'])
            ->and($storageProfile->publicRoutePrefix())->toBe('storage')
            ->and($storageProfile->InfrastructureVpnAccess)->toBe(ShardVpnAccess::PrivateNetwork)
            ->and($storageProfile->bInfrastructureRabbitPublicInbox)->toBeFalse()
            ->and($storageProfile->bEnableParentShardInheritance)->toBeFalse()
            ->and($storageProfile->ShardPublicKey)->toBe(trim(file_get_contents($files['storage'])))
            ->and(AuthenticatableRoleReference::query()->sole()->AuthenticatableIdentifier)->toBe($auth)
            ->and(AuthenticatablePermissionReference::count())->toBe(0);
        Http::fake(['https://gateway.fixture/providers/v1/action' => Http::response([
            'valid' => true, 'replacement_document' => '{"fixture":"credential"}',
        ])]);
        expect($owner->claim($email, $code, 'fixture-password-only'))->toBeTrue()
            ->and((clone $apps)->where('ApplicationOwnerAccountIdentifier', $actor)->count())->toBe(2)
            ->and(AuthenticatableRoleReference::query()->where('AuthenticatableIdentifier', $actor)->sole()->RoleIdentifier)
            ->toBe('com.epicnova.roles.network-administrator');

        $tokens = $this->mock(BearerTokenService::class);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with('network')->andReturn([
            'jti' => 'portal', 'sub' => ['account_id:'.$actor, 'authenticatable_id:'.$actor],
            'Roles' => ['com.epicnova.roles.network-administrator'], 'Permissions' => [],
        ]);
        foreach (['auth-api' => $auth, 'storage-api' => $storage] as $service => $id) {
            $this->withToken('network')->getJson('/api/v1/network-admin/server-profiles?search='.$service)
                ->assertOk()->assertJsonPath('manage_hosted', false)->assertJsonPath('pagination.total', 1)
                ->assertJsonPath('data.0.application_id', $id)->assertJsonPath('data.0.service', $service);
        }

        // Existing installations may be missing the service tag and ownership links.
        $apps->update(['ApplicationOwnerAccountIdentifier' => null]);
        $storageProfile->forceFill(['InfrastructureBootstrap' => ['operator' => 1], 'ShardDescription' => 'Operator label'])->save();
        $this->artisan('infra:seed-auth', $repair)->assertSuccessful();
        $this->artisan('infra:seed-auth', $repair)->assertSuccessful();
        expect((clone $apps)->where('ApplicationOwnerAccountIdentifier', $actor)->count())->toBe(2)
            ->and($storageProfile->refresh()->InfrastructureBootstrap)->toBe(['service' => 'storage-api', 'operator' => 1])
            ->and($storageProfile->ShardDescription)->toBe('Operator label')
            ->and(AuthenticatableRoleReference::count())->toBe(2)
            ->and(AuthenticatablePermissionReference::count())->toBe(0);

        $other = (string) Str::uuid();
        Authenticatable::query()->create(['AuthenticatableIdentifier' => $other, 'AuthenticatableType' => 'Account']);
        Account::query()->create(['AccountIdentifier' => $other, 'Region' => 'Europe']);
        $apps->update(['ApplicationOwnerAccountIdentifier' => null]);
        (clone $apps)->whereKey($storage)->update(['ApplicationOwnerAccountIdentifier' => $other]);
        $this->artisan('infra:seed-auth', $repair)->assertFailed();
        expect((clone $apps)->findOrFail($storage)->ApplicationOwnerAccountIdentifier)->toBe($other)
            ->and((clone $apps)->findOrFail($auth)->ApplicationOwnerAccountIdentifier)->toBeNull();

        $apps->update(['ApplicationOwnerAccountIdentifier' => null]);
        AuthenticatableRoleReference::query()->where('AuthenticatableIdentifier', $actor)->delete();
        $this->artisan('infra:seed-auth', $repair)->assertFailed();
        expect((clone $apps)->whereNotNull('ApplicationOwnerAccountIdentifier')->count())->toBe(0)
            ->and(AuthenticatableRoleReference::query()->sole()->AuthenticatableIdentifier)->toBe($auth);

        config(['infrastructure.storage_profile_key_file' => $files['auth']]);
        $this->artisan('infra:seed-auth')->assertExitCode(2);
        config(['infrastructure.storage_profile_key_file' => $files['storage']]);
        $storageProfile->forceFill(['bIsActive' => false])->save();
        $this->artisan('infra:seed-auth')->assertFailed();
        expect($storageProfile->refresh()->bIsActive)->toBeFalse();
    } finally {
        foreach ($files as $file) {
            unlink($file);
        }
    }
});
