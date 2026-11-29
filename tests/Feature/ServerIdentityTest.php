<?php

use App\Http\Controllers\v1\ShardController;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Shard;
use App\Services\BearerTokenService;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

beforeEach(function () {
    $database = [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'foreign_key_constraints' => true,
    ];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');

    (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();

    DB::setDefaultConnection('RestrictionsConnection');
    (require database_path('migrations/RestrictionsConnection/2026_05_18_230643_create_shards_table.php'))->up();
    DB::setDefaultConnection('AuthConnection');
});

test('a server profile is an existing shard linked to an application across the databases', function () {
    $server = Server::factory()->create(['ShardPublicKey' => 'registered profile public key']);
    $shard = Shard::query()->findOrFail($server->ShardIdentifier);
    $identity = Server::query()->with('authenticatable')->findOrFail($server->getKey())->authenticatable;

    expect($identity->getKey())->toBe($server->getKey())
        ->and($identity->AuthenticatableType)->toBe('Application')
        ->and($shard->ServerAuthenticatableIdentifier)->toBe($server->getKey())
        ->and($shard->isFillable('ServerAuthenticatableIdentifier'))->toBeFalse()
        ->and($shard->toArray())->not->toHaveKey('ServerAuthenticatableIdentifier')
        ->and($server->toArray())->not->toHaveKey('ShardPublicKey')
        ->and(Schema::connection('AuthConnection')->hasTable('Servers'))->toBeFalse()
        ->and(Schema::connection('AuthConnection')->hasTable('Shards'))->toBeFalse()
        ->and(Schema::connection('RestrictionsConnection')->hasTable('Authenticatable'))->toBeFalse();
});

test('only bound shards are server profiles and each application can bind once', function () {
    foreach (['shard.ordinary-a', 'shard.ordinary-b'] as $identifier) {
        Shard::query()->create(['ShardIdentifier' => $identifier, 'ShardPublicKey' => 'ordinary shard key']);
    }
    $server = Server::factory()->create(['ShardPublicKey' => 'registered profile public key']);

    expect(Shard::query()->count())->toBe(3)
        ->and(Server::query()->count())->toBe(1);

    expect(fn () => Server::factory()->create([
        'ServerAuthenticatableIdentifier' => $server->getKey(),
        'ShardPublicKey' => 'another profile public key',
    ]))->toThrow(QueryException::class);
});

test('a shard cannot resolve an account or deleted application as its server identity', function () {
    $server = Server::factory()->create(['ShardPublicKey' => 'registered profile public key']);
    $server->authenticatable->delete();

    $account = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => fake()->uuid(),
        'AuthenticatableType' => 'Account',
    ]);
    $wrongType = Server::factory()->create([
        'ServerAuthenticatableIdentifier' => $account->getKey(),
        'ShardPublicKey' => 'registered profile public key',
    ]);

    foreach ([$server, $wrongType] as $profile) {
        expect(Server::query()->with('authenticatable')->findOrFail($profile->getKey())->authenticatable)->toBeNull();
    }
});

test('shard writes require the admin claim and the registered HTTP verb', function () {
    $bearer = $this->mock(BearerTokenService::class);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with(null)->andThrow(new RuntimeException('No bearer token.'));
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('member')->andReturn(['Roles' => []]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(['Roles' => [ShardController::ADMIN_ROLE]]);

    $this->postJson('/api/v1/shards', [])->assertUnauthorized();
    $this->withToken('member')->postJson('/api/v1/shards', [])->assertForbidden();
    $this->withToken('admin')->postJson('/api/v1/shards/shard.example', [])->assertMethodNotAllowed();
    $this->getJson('/api/v1/shards/store')->assertNotFound();
    $this->postJson('/api/v1/shards', [
        'shard_identifier' => 'shard.example',
        'shard_public_key' => 'not a PEM public key',
        'is_active' => true,
        'server_authenticatable_identifier' => fake()->uuid(),
    ])->assertUnprocessable()->assertJsonValidationErrors(['shard_public_key', 'server_authenticatable_identifier']);

    expect(Shard::query()->count())->toBe(0);
});

test('shard CRUD uses stored identifiers and protects bound workload profiles from deletion', function () {
    $this->mock(BearerTokenService::class)
        ->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(['Roles' => [ShardController::ADMIN_ROLE]]);
    $publicKey = Server::factory()->make(['ServerAuthenticatableIdentifier' => fake()->uuid()])->ShardPublicKey;

    $this->withToken('admin')->postJson('/api/v1/shards', [
        'shard_identifier' => 'shard.example',
        'shard_public_key' => $publicKey,
        'is_active' => true,
    ])->assertCreated()->assertJsonPath('shard.ShardIdentifier', 'shard.example')
        ->assertJsonMissingPath('shard.ServerAuthenticatableIdentifier');
    $this->getJson('/api/v1/shards/lookup?shard_identifier=shard.example')->assertOk()
        ->assertJsonPath('shard.identifier', 'shard.example');
    $this->getJson('/api/v1/shards/list')->assertOk()->assertJsonPath('shards.0.ShardIdentifier', 'shard.example');
    $this->getJson('/api/v1/shards/shard.example')->assertOk()->assertJsonPath('shard.ShardIdentifier', 'shard.example');
    $this->patchJson('/api/v1/shards/shard.example', ['is_active' => false])->assertOk()
        ->assertJsonPath('shard.bIsActive', false);
    $this->deleteJson('/api/v1/shards/shard.example')->assertOk();

    $server = Server::factory()->create(['ShardPublicKey' => $publicKey]);
    $this->patchJson('/api/v1/shards/'.$server->ShardIdentifier, ['is_active' => false])->assertOk();
    $this->deleteJson('/api/v1/shards/'.$server->ShardIdentifier)->assertConflict();

    expect(Server::query()->findOrFail($server->getKey())->bIsActive)->toBeFalse();
});
