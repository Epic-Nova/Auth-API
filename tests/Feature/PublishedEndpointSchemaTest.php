<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Services\AuthDashboardSchema;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\BearerTokenService;
use App\Services\DashboardSchemaPublication;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function () {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->string('AttachableDataDescription')->nullable();
        $table->string('AttachableForType');
        $table->string('AttachmentPossibility')->default('InSettings');
        $table->string('AccessType')->default('NeedsAuthentication');
        $table->string('AuthenticationType')->default('NoAuthenticationNeeded');
        $table->string('MultiFactorAuthenticationType')->default('NoMultiFactorAuthenticationNeeded');
        $table->string('AuthenticationAndOrApprovalOn')->nullable();
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
        $table->timestamp('CreatedAt')->useCurrent();
        $table->timestamp('UpdatedAt')->useCurrent();
    });
    foreach ([
        'AuthConnection' => [
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230616_create_attached_data_table.php',
            '2026_07_23_000004_add_endpoint_discovery_to_attachable_data.php',
            '2026_07_23_000006_add_application_endpoint_schema_attachable.php',
            '2026_11_29_160000_create_published_auth_contracts.php',
        ],
        'RestrictionsConnection' => [
            '2026_05_18_230643_create_shards_table.php',
            '2026_11_02_184815_add_public_route_prefix_to_shards.php',
        ],
    ] as $connection => $files) {
        DB::usingConnection($connection, function () use ($connection, $files): void {
            foreach ($files as $file) {
                (require database_path('migrations/'.$connection.'/'.$file))->up();
            }
        });
    }
});

function endpointPublicationServer(): Server
{
    $server = Server::factory()->create([
        'ShardPublicKey' => 'test profile key',
        'bApplicationProgrammingInterface' => true,
        'bIsActive' => true,
    ]);
    config([
        'infrastructure.auth_identity_uuid' => $server->getKey(),
        'infrastructure.auth_shard_identifier' => $server->ShardIdentifier,
    ]);

    return $server;
}

test('Storage discovery and reads use the pinned Server Application and Portal Account only', function (): void {
    $auth = endpointPublicationServer();
    $auth->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $storageId = (string) Str::uuid();
    $shardId = 'infra.storage-api';
    $catalogKey = tempnam(sys_get_temp_dir(), 'storage-catalog-fixture');
    $profileKey = tempnam(sys_get_temp_dir(), 'storage-profile-fixture');
    $publicationFile = tempnam(sys_get_temp_dir(), 'storage-schema-fixture');
    file_put_contents($catalogKey, str_repeat('a', 43));
    config([
        'infrastructure.storage_catalog_application_uuid' => $storageId,
        'infrastructure.storage_catalog_shard' => $shardId,
        'infrastructure.storage_catalog_origin' => 'https://storage.example.test',
        'infrastructure.storage_catalog_token_file' => $catalogKey,
    ]);
    try {
        $endpoint = app(EndpointSchemaPublication::class);
        $endpoint->publish(app('router'));
        $contracts = [];
        foreach (EndpointSchemaManifest::storageCatalogContracts() as $operation => $contract) {
            $contract['path'] = '/api/auth'.substr($contract['path'], 4);
            $contracts[] = ['operation' => $operation] + $contract;
        }
        $schema = ['version' => 1, 'sections' => [['id' => 'storage', 'label' => 'Storage', 'operations' => [
            ['operation' => 'storage.status.read', 'label' => 'Status', 'kind' => 'action'],
            ['operation' => 'storage.definitions.lookup', 'label' => 'Lookup', 'kind' => 'action'],
        ]]]];
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        file_put_contents($profileKey, openssl_pkey_get_details($key)['key']);
        file_put_contents($publicationFile, json_encode(['operations' => $contracts, 'dashboard' => $schema], JSON_THROW_ON_ERROR));
        $publish = ['schema-file' => $publicationFile, '--dev-profile-key' => $profileKey];
        $this->artisan('nova:publish-storage-dashboard', $publish)->assertFailed();
        expect(Server::query()->find($storageId))->toBeNull();
        config(['infrastructure.dev_sandbox' => 'development']);
        $this->artisan('nova:publish-storage-dashboard', $publish)->assertSuccessful();
        $this->artisan('nova:publish-storage-dashboard', $publish)->assertSuccessful();
        $storage = Server::query()->findOrFail($storageId);
        expect($storage->ShardIdentifier)->toBe($shardId)
            ->and(AttachedData::query()->where('AttachedOnIdentifier', $storageId)->count())->toBe(1);

        $bearer = $this->mock(BearerTokenService::class);
        $bearer->shouldReceive('resolvePayloadFromBearer')->with(null)->andThrow(new RuntimeException('Missing bearer.'));
        $bearer->shouldReceive('resolvePayloadFromBearer')->with('ordinary')->andReturn(['Roles' => ['com.epicnova.roles.admin']]);
        $bearer->shouldReceive('resolvePayloadFromBearer')->with('portal')->andReturn(['token_use' => 'portal_account']);
        $status = ['schema_version' => 1, 'data' => ['status' => 'ready', 'service' => 'nova-storage']];
        $item = ['application_id' => $storage->getKey(), 'item_id' => 'gear.fixture'];
        $definition = ['schema_version' => 1, 'data' => $item + ['reference' => 'cdn:Public/gear.json',
            'version' => '1.0.0', 'sha256' => str_repeat('a', 64)]];
        Http::preventStrayRequests();
        Http::fake([
            'https://storage.example.test/health' => Http::response($status, headers: ['Content-Type' => 'application/json']),
            'https://storage.example.test/storage/v1/catalog/item-definition' => function ($request) use ($item, $definition) {
                expect($request->hasHeader('X-Storage-Catalog-Read', str_repeat('a', 43)))->toBeTrue()
                    ->and($request->hasHeader('Authorization'))->toBeFalse()
                    ->and($request->data())->toBe($item);

                return Http::response($definition, headers: ['Content-Type' => 'application/json']);
            },
        ]);

        $discovery = '/api/v1/discovery/endpoints?dashboard=storage';
        $this->getJson($discovery)->assertUnauthorized();
        $this->withToken('ordinary')->getJson($discovery)->assertForbidden();
        $this->getJson('/api/v1/storage/status')->assertForbidden();
        $this->withToken('portal')->getJson($discovery)->assertOk()->assertJsonCount(2, 'operations')
            ->assertJsonPath('data.sections.0.operations.0.operation', 'storage.status.read');
        $header = 'X-Epic-Nova-Auth-Operation';
        $this->withHeader($header, 'storage.status.read')->getJson('/api/v1/storage/status')
            ->assertOk()->assertExactJson($status)->assertHeader($header, 'storage.status.read');
        $query = http_build_query($item);
        $this->withHeader($header, 'storage.definitions.lookup')->getJson('/api/v1/storage/item-definition?'.$query)
            ->assertOk()->assertExactJson($definition)->assertHeader($header, 'storage.definitions.lookup');
        $this->getJson('/api/v1/storage/item-definition?'.$query.'&account_id='.$storage->getKey())->assertUnprocessable();
        $storage->forceFill(['bIsActive' => false])->save();
        $this->flushHeaders()->withToken('portal')->getJson($discovery)->assertNotFound();
    } finally {
        unlink($catalogKey);
        unlink($profileKey);
        unlink($publicationFile);
    }
});

test('migration and repeated bootstrap seed foundations without changing prior grants or inventing an Auth server', function (): void {
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach ([
            '2026_05_18_230642_create_roles_table.php',
            '2026_05_18_230644_create_scopes_table.php',
            '2026_05_18_230645_create_permissions_table.php',
            '2026_05_18_230649_create_role_permission_references_table.php',
            '2026_05_18_230653_create_authenticatable_role_references_table.php',
        ] as $migration) {
            (require database_path('migrations/RestrictionsConnection/'.$migration))->up();
        }
    });
    Permission::query()->create([
        'PermissionIdentifier' => 'AttachableData.Manage', 'PermissionDescription' => 'Operator definition', 'bIsActive' => false,
    ]);
    $migration = require database_path('migrations/RestrictionsConnection/2026_11_29_000001_seed_auth_definitions.php');
    $migration->up();
    expect(Role::query()->find(NetworkApplicationOwnership::ROLE))->not->toBeNull()
        ->and(Permission::query()->find('com.epicnova.permissions.environments.development'))->not->toBeNull()
        ->and(Scope::query()->count())->toBe(0)
        ->and(AttachedData::query()->count())->toBe(0);

    $configured = endpointPublicationServer();
    $configured->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $another = Server::factory()->create(['ShardPublicKey' => 'operator profile key', 'bApplicationProgrammingInterface' => true]);
    Scope::query()->create(['ScopeIdentifier' => 'mesh.registry.read', 'ScopeShard' => $another->ShardIdentifier,
        'ScopeDescription' => 'Operator scope', 'bIsActive' => false]);

    $this->artisan('db:seed', ['--force' => true])->assertSuccessful();
    $this->artisan('db:seed', ['--force' => true])->assertSuccessful();
    $entry = AttachedData::query()->sole();
    $publication = json_decode($entry->AttachedData, true, flags: JSON_THROW_ON_ERROR);
    expect($entry->AttachedOnIdentifier)->toBe($configured->getKey())
        ->and(app(EndpointSchemaPublication::class)->publishedSchema()['operations'])->toEqual(EndpointSchemaManifest::contracts())
        ->and($publication['dashboard']['sections'][0]['id'])->toBe('accounts')
        ->and(Permission::query()->findOrFail('AttachableData.Manage')->PermissionDescription)->toBe('Operator definition')
        ->and(Permission::query()->findOrFail('AttachableData.Manage')->bIsActive)->toBeFalse()
        ->and(Scope::query()->findOrFail('mesh.registry.read')->ScopeShard)->toBe($another->ShardIdentifier)
        ->and(Scope::query()->findOrFail('mesh.registry.read')->bIsActive)->toBeFalse()
        ->and(Role::query()->whereKey('com.epicnova.roles.trusted-developer')->exists())->toBeTrue()
        ->and(Permission::query()->whereKey('com.epicnova.auth.oauth-management.clients.update.client_secret_WX')->exists())->toBeTrue()
        ->and(Scope::query()->whereKey('com.epicnova.auth.oauth-management.clients.update')->exists())->toBeTrue()
        ->and(Scope::query()->findOrFail('portal.network.read')->ScopeShard)->toBe($configured->ShardIdentifier)
        ->and(DB::connection('RestrictionsConnection')->table('AuthenticatableRoleReferences')->count())->toBe(0);
});

test('publishes external endpoint contracts on the configured Server Application only', function () {
    $server = endpointPublicationServer();
    $path = '/api/v1/discovery/endpoints';
    $this->getJson($path)->assertOk()->assertJsonPath('pagination.total', 4);
    $command = 'nova:publish-api-schema';
    $this->artisan($command)->assertSuccessful();
    $this->artisan($command)->assertSuccessful();
    $record = AttachedData::query()->sole();
    $publication = json_decode($record->AttachedData, true, flags: JSON_THROW_ON_ERROR);

    expect($record->AttachedDataType)->toBe(AttachableData::APPLICATION_ENDPOINT_SCHEMA)
        ->and($record->AttachedOn)->toBe('Server')
        ->and($record->AttachedOnIdentifier)->toBe($server->getKey())
        ->and($publication['application_id'])->toBe($server->getKey())
        ->and($publication['shard_id'])->toBe($server->ShardIdentifier)
        ->and(app(EndpointSchemaPublication::class)->publishedSchema()['operations'])->toEqual(EndpointSchemaManifest::contracts())
        ->and($server->attachedData()->count())->toBe(0);

    $this->getJson($path.'/shards.lookup')->assertOk()
        ->assertJsonPath('data.required.0.name', 'shard_identifier')
        ->assertJsonMissingPath('data.public');
    $this->getJson($path.'/network-admin.applications.list')->assertNotFound();
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-user')->andReturn(['jti' => 'catalog-fixture']);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('invalid')->andThrow(new RuntimeException('Invalid credential.'));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('portal-consent')->andReturn(['token_use' => 'portal_account']);
    $this->getJson($path.'/oauth.grants.catalog')->assertNotFound();
    $this->withToken('catalog-user')->getJson($path.'/oauth.grants.request')->assertNotFound();
    $this->withToken('portal-consent')->getJson($path.'/oauth.grants.request')->assertOk()
        ->assertJsonPath('data.authentication', 'required')->assertJsonPath('data.path', '/api/v1/oauth/grants/request');
    $this->withToken('catalog-user')->getJson($path.'/network-admin.applications.list')->assertOk()
        ->assertHeader('Vary', 'Authorization')
        ->assertJsonPath('data.authentication', 'required')
        ->assertJsonPath('data.path', '/api/v1/network-admin/applications')
        ->assertJsonMissingPath('data.application_id');
    $this->getJson($path.'/shards.delete')->assertOk()->assertJsonPath('data.method', 'DELETE');
    $this->getJson($path.'/authentication.impersonate')->assertNotFound();
    $this->withToken('invalid')->getJson($path)->assertUnauthorized();
});

test('the legacy capability surface projects only the registered and visible Server Application publication', function (): void {
    $server = endpointPublicationServer();
    $server->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $this->getJson('/api/v1')->assertOk()->assertJsonPath('features', []);
    $this->getJson('/api/v1/shards')->assertOk()->assertJsonPath('capabilities', []);
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $this->getJson('/api/v1')->assertOk()
        ->assertJsonFragment(['features' => ['authentication', 'authentication-providers', 'authorisation', 'native-login', 'server-login', 'shards']]);
    foreach (['device-authorization', 'device-token'] as $step) {
        $this->getJson('/api/v1/discovery/endpoints/native-login.'.$step)->assertOk()
            ->assertJsonPath('data.method', 'POST')->assertJsonPath('data.path', '/api/auth/v1/native-login/'.$step);
    }
    $this->getJson('/api/v1/discovery/endpoints/native-login.decision')->assertNotFound();
    $this->getJson('/api/v1/shards')->assertOk()
        ->assertJsonPath('capabilities.list.path', '/api/auth/v1/shards/list')
        ->assertJsonMissingPath('capabilities.delete');

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-user')->andReturn(['jti' => 'catalog-fixture']);
    $this->withToken('catalog-user')->getJson('/api/v1/shards')->assertOk()
        ->assertJsonPath('capabilities.delete.operation', 'shards.delete');

    $server->forceFill(['bIsActive' => false])->save();
    $this->withoutToken()->getJson('/api/v1/shards')->assertOk()->assertJsonPath('capabilities', []);
});

test('preserves the published row when the configured Application and Shard disagree', function () {
    $server = endpointPublicationServer();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $unrelated = Server::factory()->create([
        'ShardPublicKey' => 'other test profile key',
        'bApplicationProgrammingInterface' => true,
    ]);
    config(['infrastructure.auth_identity_uuid' => $unrelated->getKey()]);
    $this->artisan('nova:publish-api-schema')->assertFailed();
    expect(AttachedData::query()->sole()->AttachedOnIdentifier)->toBe($server->getKey());
    $this->getJson('/api/v1/discovery/endpoints')->assertOk()->assertJsonPath('pagination.total', 4);
});

test('declines altered publication bindings and blocks generic edits to the attached schema', function () {
    $server = endpointPublicationServer();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $attachment = AttachedData::query()->sole();
    $invalid = EndpointSchemaManifest::contracts()['shards.lookup'];
    $invalid['path'] = '/api/v1/internal/other';
    DB::connection('AuthConnection')->table('PublishedAuthContracts')->where('Operation', 'shards.lookup')
        ->update(['Contract' => json_encode($invalid, JSON_THROW_ON_ERROR)]);
    $catalog = '/api/v1/discovery/endpoints';
    $this->getJson($catalog.'/shards.lookup')->assertNotFound();
    $this->getJson($catalog.'/shards.list')->assertOk();

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'], 'Permissions' => ['AttachableData.Manage'],
    ]);
    $this->withToken('attachment-manager')->getJson('/api/v1/attachable-data/lookup?AttachableDataName='.AttachableData::APPLICATION_ENDPOINT_SCHEMA)
        ->assertNotFound();
    $this->deleteJson('/api/v1/attachable-data/detach', [
        'AttachedOn' => 'Server', 'AttachedOnIdentifier' => $server->getKey(), 'AttachedDataType' => AttachableData::APPLICATION_ENDPOINT_SCHEMA,
    ])->assertNotFound();
    expect($attachment->fresh())->not->toBeNull();

    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $this->withoutToken()->getJson($catalog.'/shards.lookup')->assertOk();
});

test('every published route has reviewed editor placements or a dedicated flow and independent native scope', function (): void {
    $coverage = json_decode(file_get_contents(base_path('tests/Fixtures/auth-editor-coverage.json')), true, flags: JSON_THROW_ON_ERROR);
    $contracts = EndpointSchemaManifest::contracts();
    $dashboard = AuthDashboardSchema::document();
    $projected = DashboardSchemaPublication::project($dashboard, array_keys($contracts));
    expect(array_keys($coverage))->toBe(array_keys($contracts))
        ->and($projected)->toEqual($dashboard);
    $placements = [];
    foreach ($projected['sections'] as $section) {
        foreach ($section['operations'] as $item) {
            $id = $item['operation'];
            $placements[$id][] = $section['id'];
            $contract = $contracts[$id];
            $inputs = array_column([...$contract['required'], ...$contract['optional']], 'name');
            $fields = [...array_keys($item['bindings'] ?? []), ...array_column($item['fields'] ?? [], 'name')];
            expect(array_diff($inputs, $fields, ['page', 'per_page', 'search']))->toBe([])
                ->and(array_diff($fields, $inputs))->toBe([])
                ->and($fields)->toBe(array_unique($fields));
            if (isset($item['resultPath'])) {
                expect(array_column($contract['returns']['fields'], 'name'))->toContain($item['resultPath']);
            }
        }
    }

    $routes = [];
    foreach (app('router')->getRoutes() as $route) {
        foreach ($route->methods() as $method) {
            $routes[$method.' /'.$route->uri()] = true;
        }
    }
    foreach ($coverage as $id => $entry) {
        expect($entry['route'])->toBe($contracts[$id]['method'].' '.$contracts[$id]['path'])
            ->and(isset($routes[$entry['route']]))->toBeTrue()
            ->and($placements[$id] ?? [])->toBe($entry['sections'] ?? [])
            ->and(isset($entry['flow']))->toBe(! isset($placements[$id]))
            ->and(NativeOperatorAccess::allowsAuthOperation($id))->toBe($entry['nativeBoundOperation']);
    }
    expect($placements)->toHaveCount(119)
        ->and($coverage)->toHaveCount(149)
        ->and(array_intersect_key($coverage, array_flip(DashboardSchemaPublication::STORAGE_OPERATIONS)))->toHaveCount(2)
        ->and(array_intersect_key($coverage, array_flip(DashboardSchemaPublication::CDN_OPERATIONS)))->toHaveCount(3);

    $page = [];
    foreach (array_slice($contracts, 0, 20, true) as $operation => $contract) {
        unset($contract['public']);
        $contract['path'] = '/api/auth'.substr($contract['path'], 4);
        $page[] = ['operation' => $operation] + $contract;
    }
    expect(strlen(json_encode(['dashboard' => $projected, 'data' => $page], JSON_THROW_ON_ERROR, 12)))->toBeLessThan(64512);
});

test('exports only the aliases authorized by the configured Shard and authenticates protected route discovery', function () {
    $server = endpointPublicationServer();
    $server->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $path = '/api/v1/discovery/endpoints';
    $this->getJson($path)->assertOk()->assertJsonPath('pagination.total', 0);
    $this->artisan('nova:publish-api-schema')->assertSuccessful();

    $this->getJson($path.'/shards.list')->assertOk()->assertJsonPath('data.path', '/api/auth/v1/shards/list');
    $this->getJson($path.'/network-admin.applications.list')->assertNotFound();
    $this->getJson($path.'/unknown.internal')->assertNotFound();
    $this->getJson($path)->assertOk()->assertJsonMissingPath('dashboard');
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-user')->andReturn(['jti' => 'catalog-fixture']);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-admin')->andReturn([
        'jti' => 'admin-fixture', 'Roles' => ['com.epicnova.roles.admin'],
    ]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('attachment-admin')->andReturn([
        'jti' => 'attachment-admin-fixture', 'Roles' => ['com.epicnova.roles.admin', 'TrustedApplicationsOnly'], 'Permissions' => ['AttachableData.Manage'],
    ]);
    $managed = $this->withToken('catalog-admin')->getJson($path.'?per_page=1')->assertOk()
        ->assertJsonCount(10, 'dashboard.sections')
        ->assertJsonPath('dashboard.sections.0.operations.0.operation', 'accounts.list')
        ->assertJsonPath('dashboard.sections.0.operations.0.kind', 'list')->json('dashboard.sections');
    $sections = collect($managed)->keyBy('id');
    $accounts = collect($sections['accounts']['operations'])->keyBy('operation');
    expect($accounts['bans.create']['bindings'])->toBe(['authenticatable_identifier' => 'Identifier'])
        ->and($accounts['bans.create']['fields'][1]['options'][1]['value'])->toBe('Temporary')
        ->and(collect($sections['roles']['operations'])->pluck('operation')->all())->toContain('authorisation.roles.update')
        ->and(collect($sections['shards']['operations'])->pluck('operation')->all())->toContain('shards.delete')
        ->and(collect($sections['attachable-data']['operations'])->pluck('operation')->all())->not->toContain('attachable-data.types.create');
    $roles = collect($sections['roles']['operations'])->keyBy('operation');
    expect(array_column($roles['authorisation.roles.create']['fields'], 'name'))->toBe(['role_identifier', 'parent_role_identifier'])
        ->and($roles['authorisation.roles.lookup'])->not->toHaveKey('bindings')
        ->and(array_column($roles['authorisation.roles.update']['fields'], 'name'))->toBe([
            'parent_role_identifier', 'permission_identifiers', 'scope_identifiers', 'shard_identifiers', 'permission_collection_identifiers',
        ])
        ->and($sections->keys()->all())->not->toContain('temporary-attachments', 'access-sessions', 'sessions');
    $attachments = $this->withToken('attachment-admin')->getJson($path.'?per_page=1')->assertOk()
        ->assertJsonFragment(['operation' => 'attachable-data.types.create'])->json('dashboard.sections');
    $temporary = collect($attachments)->firstWhere('id', 'temporary-attachments');
    expect($temporary['parent'])->toBe('attachable-data')
        ->and(array_column($temporary['operations'], 'operation'))->toBe([
            'attachable-data.temporary.list', 'attachable-data.temporary.attach', 'attachable-data.temporary.update', 'attachable-data.temporary.detach',
        ]);
    $target = collect($temporary['operations'][1]['fields'])->firstWhere('name', 'AttachedOn');
    expect(array_column($target['options'], 'value'))->not->toContain('AuthenticationProvider');
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('session-manager')->andReturn([
        'jti' => 'session-fixture', 'Permissions' => ['Auth.Session.Manage'],
    ]);
    $sessions = $this->withToken('session-manager')->getJson($path)->assertOk()->json('dashboard.sections');
    expect(array_column($sessions, 'id'))->toBe(['sessions', 'access-sessions']);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('portal-consent')->andReturn(['token_use' => 'portal_account']);
    $this->getJson($path.'/oauth.grants.catalog')->assertNotFound();
    $this->withToken('catalog-user')->getJson($path.'/oauth.grants.request')->assertNotFound();
    $this->withToken('portal-consent')->getJson($path.'/oauth.grants.request')->assertOk()
        ->assertJsonPath('data.authentication', 'required')->assertJsonPath('data.path', '/api/auth/v1/oauth/grants/request');
    $this->withToken('catalog-user')->getJson($path.'/network-admin.applications.list')->assertOk()
        ->assertJsonPath('data.path', '/api/auth/v1/network-admin/applications')
        ->assertJsonPath('data.authentication', 'required');
    $this->getJson($path)->assertOk()->assertJsonMissingPath('dashboard');

    $record = AttachedData::query()->sole();
    $data = json_decode($record->AttachedData, true, flags: JSON_THROW_ON_ERROR);
    expect($data['route_prefix'])->toBe('auth')
        ->and(app(EndpointSchemaPublication::class)->publishedSchema()['operations']['shards.list']['path'])->toBe('/api/v1/shards/list');
    $data['route_prefix'] = 'foreign';
    $record->update(['AttachedData' => json_encode($data, JSON_THROW_ON_ERROR)]);
    $this->getJson($path)->assertOk()->assertJsonPath('pagination.total', 0);

    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $this->withoutToken()->getJson($path.'/shards.list')->assertOk();
    $server->forceFill(['PublicRoutePrefix' => 'invalid/name'])->save();
    $this->artisan('nova:publish-api-schema')->assertFailed();
    $this->getJson($path)->assertOk()->assertJsonPath('pagination.total', 0);
    $this->getJson('/api/auth/v1/server-login/profile/infra.auth-api')->assertNotFound();
});

test('CDN dashboard discovery requires an exact separately registered CDN Application publication', function (): void {
    $authServer = endpointPublicationServer();
    $authServer->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $path = '/api/v1/discovery/endpoints?dashboard=cdn';
    $this->getJson($path)->assertNotFound();
    $cdn = Server::factory()->create([
        'ShardPublicKey' => 'cdn test profile key', 'bApplicationProgrammingInterface' => true,
        'bIsActive' => true, 'PublicRoutePrefix' => 'cdn',
    ]);
    $schema = [
        'operations' => [[
            'operation' => 'cdn.assets.list', 'method' => 'GET', 'path' => '/api/cdn/v1/assets',
            'description' => 'List the visible published assets.', 'authentication' => 'none',
            'required' => [], 'optional' => [], 'returns' => ['type' => 'object', 'content_type' => 'application/json'],
        ]],
        'dashboard' => ['version' => 1, 'sections' => [[
            'id' => 'assets', 'label' => 'Assets',
            'operations' => [['operation' => 'cdn.assets.list', 'label' => 'List assets', 'resultPath' => 'data']],
        ]]],
    ];
    app(EndpointSchemaPublication::class)->publishCdnDashboard($schema);
    expect(AttachedData::query()->where('AttachedOnIdentifier', $cdn->getKey())->exists())->toBeTrue();
    $this->getJson($path)->assertOk()
        ->assertJsonPath('data.sections.0.id', 'assets')
        ->assertJsonPath('operations.0.path', '/api/cdn/v1/assets');
    $cdn->forceFill(['bIsActive' => false])->save();
    $this->getJson($path)->assertNotFound();
});

test('the CDN seeder verifies and retains only the dedicated development public binding', function (): void {
    $auth = endpointPublicationServer();
    $identifier = (string) Str::uuid();
    $arguments = ['shard' => 'infra.cdn', 'application-uuid' => $identifier];
    $temporary = tempnam(sys_get_temp_dir(), 'cdn-pub-');
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $profile = openssl_pkey_get_details($key)['key'];
    file_put_contents($temporary, $profile);
    try {
        $arguments['public-key-file'] = $temporary;
        $this->artisan('infra:seed-cdn', $arguments)->assertFailed();
        config(['infrastructure.dev_sandbox' => 'development']);
        $this->artisan('infra:seed-cdn', [...$arguments, 'application-uuid' => $auth->getKey()])->assertExitCode(2);
        $this->artisan('infra:seed-cdn', $arguments)->assertSuccessful();
        $this->artisan('infra:seed-cdn', $arguments)->assertSuccessful();
        $this->artisan('infra:seed-cdn', [...$arguments, 'application-uuid' => (string) Str::uuid()])->assertFailed();
        $cdn = Server::query()->findOrFail($identifier);
        expect($cdn->publicRoutePrefix())->toBe('cdn')
            ->and($cdn->ShardPublicKey)->toBe(trim($profile))
            ->and($cdn->InfrastructureBootstrap)->toBe(['service' => 'cdn'])
            ->and($cdn->bEnableParentShardInheritance)->toBeFalse();
    } finally {
        unlink($temporary);
    }
});

test('binds forwarded operations to Laravel actions and keeps the endpoint authorization in force', function () {
    $server = endpointPublicationServer();
    $server->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $header = 'X-Epic-Nova-Auth-Operation';
    $this->getJson('/api/v1/discovery/endpoints?page=2&per_page=1')
        ->assertOk()->assertJsonPath('route_binding', 1);

    $this->withHeader($header, 'shards.show')->getJson('/api/v1/shards/list')->assertNotFound();
    $this->withHeader($header, 'shards.list')->postJson('/api/v1/shards')->assertNotFound();
    $this->getJson('/api/v1/shards/list')->assertOk()->assertHeader($header, 'shards.list');
    $this->withHeader($header, 'shards.delete')->deleteJson('/api/v1/shards/'.$server->ShardIdentifier)
        ->assertUnauthorized();

    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-user')->andReturn(['jti' => 'catalog-fixture']);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('workload', $server->ShardIdentifier)->andReturn([
        'token_use' => 'workload', 'application_id' => $server->ShardIdentifier, 'sub' => ['authenticatable_id:'.$server->getKey()],
    ]);
    $this->withToken('catalog-user')->deleteJson('/api/v1/shards/'.$server->ShardIdentifier)
        ->assertForbidden();
    expect(Server::query()->find($server->getKey()))->not->toBeNull();

    $this->withHeader($header, 'authentication.challenges.start')->postJson('/api/v1/authentication/challenges')
        ->assertForbidden();
    $this->withHeader($header, 'server-login.profile')->withToken('workload')
        ->getJson('/api/v1/server-login/profile/'.$server->ShardIdentifier)->assertOk()
        ->assertHeader($header, 'server-login.profile')->assertJsonPath('route_prefix', 'auth');
});

test('resolves a single protected contract with more than 256 indexed entries', function () {
    $server = endpointPublicationServer();
    $server->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $published = EndpointSchemaManifest::contracts();
    $fixture = $published['shards.list'];
    for ($index = 0; $index < 270; $index++) {
        $published['fixture.read-'.$index] = [...$fixture, 'path' => '/api/v1/test-fixtures/'.$index];
    }

    // Exercise the storage layout without adding fixture routes to the production manifest.
    DB::connection('AuthConnection')->transaction(function () use ($server, $published): void {
        (new ReflectionMethod(EndpointSchemaPublication::class, 'writeIndexed'))
            ->invoke(app(EndpointSchemaPublication::class), $server, 'auth', $published, null);
    });

    expect(DB::connection('AuthConnection')->table('PublishedAuthContracts')->count())->toBe(count($published));
    $path = '/api/v1/discovery/endpoints/resolve?';
    $protected = $path.http_build_query(['method' => 'GET', 'path' => '/api/v1/accounts/list']);
    $this->getJson($protected)->assertUnauthorized();
    $this->mock(BearerTokenService::class)->shouldReceive('resolvePayloadFromBearer')->with('resolver-fixture')
        ->andReturn(['jti' => 'resolver-fixture']);

    $connection = DB::connection('AuthConnection');
    $connection->enableQueryLog();
    try {
        $this->withToken('resolver-fixture')->getJson($protected)->assertOk()
            ->assertJsonPath('forward_bearer', true)->assertJsonPath('data.operation', 'accounts.list');
        $reads = collect($connection->getQueryLog())->filter(fn (array $read): bool => str_contains($read['query'], 'PublishedAuthContracts'));
        expect($reads)->toHaveCount(1)
            ->and(strtolower($reads->first()['query']))->toContain('routehash', 'limit 1');
    } finally {
        $connection->disableQueryLog();
    }

    $this->withoutToken()->getJson($path.http_build_query(['method' => 'GET', 'path' => '/api/v1/shards/infra.auth-api']))
        ->assertOk()->assertJsonPath('forward_bearer', false)->assertJsonPath('data.operation', 'shards.show');
    $this->getJson($path.http_build_query(['method' => 'GET', 'path' => '/api/v1/test-fixtures/269']))->assertNotFound();
});

test('publishes the server profile parent and the shard help content with the dashboard', function () {
    endpointPublicationServer();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    $sections = collect(app(EndpointSchemaPublication::class)->publishedSchema()['dashboard']['sections'])->keyBy('id');
    expect($sections['server-profiles']['parent'])->toBe('shards')
        ->and($sections['server-profiles']['label'])->toBe('Server Shard Profiles')
        ->and($sections['shards']['help']['paragraphs'])->toHaveCount(3)
        ->and($sections['shards']['help']['title'])->toBe('Shard profiles and server shard profiles');
});

test('native network role validation resolves through the gateway and reflects live revocation', function (): void {
    DB::usingConnection('AuthConnection', function (): void {
        foreach (['2026_05_18_230608_create_accounts_table.php', '2026_05_18_230621_create_issued_tokens_table.php'] as $file) {
            (require database_path('migrations/AuthConnection/'.$file))->up();
        }
    });
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306*.php')) as $file) {
            if (! str_ends_with($file, '_create_shards_table.php')) {
                (require $file)->up();
            }
        }
    });
    $server = endpointPublicationServer();
    $server->forceFill(['PublicRoutePrefix' => 'auth'])->save();
    $this->artisan('nova:publish-api-schema')->assertSuccessful();
    config(['auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'operator-test'])->all()]);
    $account = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $account, 'Region' => 'Europe']);
    Role::query()->firstOrCreate(['RoleIdentifier' => NetworkApplicationOwnership::ROLE]);
    $assignment = AuthenticatableRoleReference::query()->create([
        'AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account,
        'RoleIdentifier' => NetworkApplicationOwnership::ROLE,
    ]);
    $token = app(NativeOperatorAccess::class)->issue($account, [
        'Roles' => [NetworkApplicationOwnership::ROLE], 'Permissions' => [],
    ])['access_token'];

    $resolve = '/api/v1/discovery/endpoints/resolve?';
    $path = '/api/v1/authentication/validate';
    $operation = 'X-Epic-Nova-Auth-Operation';
    $this->withToken($token)->getJson($resolve.http_build_query(['method' => 'POST', 'path' => $path]))
        ->assertOk()->assertJsonPath('forward_bearer', true)->assertJsonPath('data.operation', 'authentication.validate');
    $sections = $this->getJson('/api/v1/discovery/endpoints')->assertOk()->json('dashboard.sections');
    $actions = collect($sections)->pluck('operations')->flatten(1)->pluck('operation')->all();
    expect($actions)->toContain('network-admin.mesh.snapshot')
        ->not->toContain('network-admin.applications.list', 'authorisation.roles.update', 'authentication.tokens.list');
    $this->getJson($resolve.http_build_query(['method' => 'GET', 'path' => '/api/v1/network-admin/applications']))->assertNotFound();
    $this->getJson($resolve.http_build_query(['method' => 'DELETE', 'path' => '/api/v1/authentication/revoke']))->assertNotFound();
    $this->postJson($path)->assertUnauthorized();
    $this->postJson($path, [], [$operation => 'authentication.validate'])
        ->assertOk()->assertHeader($operation, 'authentication.validate')->assertJsonPath('valid', true)
        ->assertJsonPath('payload.Roles', [NetworkApplicationOwnership::ROLE]);
    $snapshot = '/api/v1/network-admin/mesh/snapshot';
    $binding = [$operation => 'network-admin.mesh.snapshot'];
    $this->getJson($resolve.http_build_query(['method' => 'GET', 'path' => $snapshot]))
        ->assertOk()->assertJsonPath('forward_bearer', true)->assertJsonPath('data.operation', 'network-admin.mesh.snapshot');
    $this->getJson($snapshot)->assertUnauthorized();
    $this->getJson('/api/v1/celestia-instances/election')->assertUnauthorized();
    $node = ['instance_id' => 'edge-a', 'health' => 'healthy', 'expires_at' => now()->addMinute()->toIso8601String()];
    Cache::put('celestia:mesh:v2:instances', ['edge-a' => now()->timestamp + 60], 60);
    Cache::put('celestia:mesh:v2:instance:edge-a', $node + ['mesh_endpoint' => 'https://private', 'capabilities' => ['mesh.primary']], 60);
    $this->getJson($snapshot, $binding)->assertOk()->assertHeader($operation, 'network-admin.mesh.snapshot')
        ->assertJsonPath('instances', [$node])->assertJsonMissingPath('instances.0.mesh_endpoint')
        ->assertJsonMissingPath('instances.0.capabilities');
    $gateway = tempnam(sys_get_temp_dir(), 'native-verifier');
    $secret = Str::random(43);
    file_put_contents($gateway, $secret);
    config(['infrastructure.workload_verifier_token_file' => $gateway]);
    $context = fn (string $credential, string $authority) => $this->call('POST', '/api/v1/internal/deployment/context', [], [], [], [
        'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json',
        'HTTP_AUTHORIZATION' => 'Bearer '.$credential, 'HTTP_X_INFRA_AUTHORITY' => $authority,
    ], '{}');
    try {
        $context($token, 'invalid')->assertForbidden();
        $context('invalid', $secret)->assertUnauthorized();
        $context($token, $secret)->assertOk()->assertExactJson(['allowed' => true, 'native_operator' => true]);
        $assignment->delete();
        $context($token, $secret)->assertForbidden();
        $this->getJson($snapshot, $binding)->assertForbidden();
    } finally {
        unlink($gateway);
    }
    $this->postJson($path, [], [$operation => 'authentication.validate'])
        ->assertOk()->assertJsonPath('payload.Roles', []);
});
