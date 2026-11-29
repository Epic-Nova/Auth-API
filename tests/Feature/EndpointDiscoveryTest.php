<?php

use App\Models\Authentication\AttachableData;
use App\Services\BearerTokenService;
use App\Services\EndpointDiscoveryCatalog;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

beforeEach(function () {
    config(['infrastructure.auth_identity_uuid' => null, 'infrastructure.auth_shard_identifier' => null]);
    config(['database.connections.AuthConnection' => [
        'driver' => 'sqlite',
        'database' => ':memory:',
    ]]);
    DB::purge('AuthConnection');
    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->string('AttachableForType');
        $table->string('AccessType')->default('NeedsAuthentication');
    });
    $migration = require database_path('migrations/AuthConnection/2026_07_23_000004_add_endpoint_discovery_to_attachable_data.php');
    $migration->up();
    $migration->up();
});

test('discovers API owned operations with stable pagination and typed contracts', function () {
    $first = $this->getJson('/api/v1/discovery/endpoints?per_page=2')
        ->assertOk()
        ->assertJsonPath('schema_version', 1)
        ->assertJsonPath('pagination', ['page' => 1, 'per_page' => 2, 'total' => 4])
        ->assertJsonCount(2, 'data')
        ->assertJsonPath('data.0.operation', 'server-login.issue')
        ->assertJsonPath('data.0.method', 'POST')
        ->assertJsonPath('data.0.returns.content_type', 'application/jose')
        ->assertJsonPath('data.0.required.0.location', 'body')
        ->assertJsonPath('data.1.authentication', 'required')
        ->assertJsonMissingPath('data.0.handler')
        ->json('data.0');
    $this->getJson('/api/v1/discovery/endpoints/server-login.issue')
        ->assertExactJson(['schema_version' => 1, 'data' => $first]);
    $this->getJson('/api/v1/discovery/endpoints?page=2&per_page=2')
        ->assertOk()
        ->assertJsonPath('data.0.operation', 'shards.list')
        ->assertJsonPath('data.0.path', '/api/v1/shards/list')
        ->assertJsonPath('data.1.path', '/api/v1/shards/{id}')
        ->assertJsonPath('data.1.required.0.name', 'id');
    $this->getJson('/api/v1/discovery/endpoints?page=3&per_page=2')
        ->assertOk()
        ->assertJsonPath('data', []);
    $this->getJson('/api/v1/discovery/endpoints?page=1001&per_page=51')
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['page', 'per_page']);
    $this->getJson('/api/v1/discovery/endpoints/unknown.operation')->assertNotFound();
    $this->postJson('/api/v1/discovery/endpoints')->assertMethodNotAllowed();
});

test('publishes only approved typed metadata and rejects a malformed owned record', function () {
    $connection = DB::connection('AuthConnection');
    $name = AttachableData::ENDPOINT_DISCOVERY_PREFIX.'shards.list';
    $original = AttachableData::query()->findOrFail($name);
    expect($original->toArray())->not->toHaveKey('EndpointDiscoveryMetadata');
    $metadata = json_decode($original->EndpointDiscoveryMetadata, true, flags: JSON_THROW_ON_ERROR);
    $connection->table('AttachableData')->insert([
        'AttachableDataName' => AttachableData::ENDPOINT_DISCOVERY_PREFIX.'unknown.operation',
        'AttachableDataCategory' => EndpointDiscoveryCatalog::CATEGORY,
        'AttachableForType' => 'Server',
        'AccessType' => 'NoAccess',
        'EndpointDiscoveryMetadata' => $original->EndpointDiscoveryMetadata,
    ]);
    $metadata['unexpected'] = 'outside the public contract';
    $connection->table('AttachableData')->where('AttachableDataName', $name)
        ->update(['EndpointDiscoveryMetadata' => json_encode($metadata, JSON_THROW_ON_ERROR)]);

    $this->getJson('/api/v1/discovery/endpoints')->assertOk()->assertJsonPath('pagination.total', 3);
    $this->getJson('/api/v1/discovery/endpoints/shards.list')->assertNotFound();
    $this->getJson('/api/v1/discovery/endpoints/unknown.operation')->assertNotFound();
});

test('reserves discovery attachables from generic writers', function () {
    $this->mock(BearerTokenService::class)
        ->shouldReceive('resolvePayloadFromBearer')->with('manager')->andReturn([
            'Roles' => ['TrustedApplicationsOnly'],
            'Permissions' => ['AttachableData.Manage'],
        ]);
    $this->withToken('manager')->postJson('/api/v1/attachable-data/create-type', [
        'AttachableDataName' => 'API.Discovery.unknown.operation',
        'AttachableForType' => ['Account'],
        'AuthenticationType' => 'NoAuthenticationNeeded',
        'MultiFactorAuthenticationType' => 'NoMultiFactorAuthenticationNeeded',
        'ValueMatchType' => 'NoMatchType',
        'AttachmentPossibility' => ['InSettings'],
        'AccessType' => 'PublicAvailable',
    ])->assertUnprocessable()->assertJsonValidationErrors('AttachableDataName');
    $this->getJson('/api/v1/attachable-data/lookup?AttachableDataName=api.discovery.shards.list')
        ->assertNotFound();
    $this->deleteJson('/api/v1/attachable-data/delete-type', ['AttachableDataName' => 'api.discovery.shards.list'])
        ->assertNotFound();
    $this->getJson('/api/v1/discovery/endpoints/shards.list')->assertOk();
});

test('registers legacy operations with explicit verbs and access controls', function () {
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with(null)->andThrow(new RuntimeException('Missing credentials.'));
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('ordinary')->andReturn(['jti' => 'own-session', 'Roles' => [], 'Permissions' => []]);
    $this->getJson('/api/v1/authentication/login')->assertMethodNotAllowed();
    $this->getJson('/api/v1/oauth/token')->assertMethodNotAllowed();
    $this->getJson('/api/v1/accounts')->assertUnauthorized();
    $this->getJson('/api/v1/accounts/unknown-operation')->assertNotFound();
    $this->withToken('ordinary')->getJson('/api/v1/accounts')->assertForbidden();
    $this->getJson('/api/v1/authentication/lookup-issued-tokens')->assertForbidden();
    $this->deleteJson('/api/v1/authentication/revoke', ['jti' => 'different-session'])->assertForbidden();
});
