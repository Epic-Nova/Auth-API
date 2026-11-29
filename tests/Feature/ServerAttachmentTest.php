<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use App\Models\Authentication\TemporarilyAttachedData;
use App\Services\BearerTokenService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function () {
    $connection = [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'foreign_key_constraints' => true,
    ];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $connection,
        'database.connections.RestrictionsConnection' => $connection,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');

    // SQLite has no MariaDB SET type. Preserve its comma-delimited representation in this fixture.
    Schema::create('AttachableData', function (Blueprint $table) {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableForType');
        $table->string('AuthenticationType')->default('NoAuthenticationNeeded');
        $table->string('MultiFactorAuthenticationType')->default('NoMultiFactorAuthenticationNeeded');
        $table->string('AuthenticationAndOrApprovalOn')->nullable();
        $table->string('AttachmentPossibility')->default('InSettings');
        $table->string('ValueMatchType')->default('NoMatchType');
        $table->string('AccessType')->default('NeedsAuthentication');
        $table->timestamp('CreatedAt')->useCurrent();
        $table->timestamp('UpdatedAt')->useCurrent();
    });

    foreach ([
        '2026_05_18_230606_create_authenticatable_table.php',
        '2026_05_18_230608_create_accounts_table.php',
        '2026_05_18_230609_create_profiles_table.php',
        '2026_05_18_230610_create_authentication_providers_table.php',
        '2026_05_18_230615_create_attachable_data_states_table.php',
        '2026_05_18_230616_create_attached_data_table.php',
        '2026_05_18_230617_create_temporarily_attached_data_table.php',
    ] as $file) {
        (require database_path('migrations/AuthConnection/'.$file))->up();
    }

    DB::usingConnection('RestrictionsConnection', function () {
        (require database_path('migrations/RestrictionsConnection/2026_05_18_230643_create_shards_table.php'))->up();
    });
});

test('attachment operations require explicit permission and the registered HTTP method', function () {
    $definition = AttachableData::factory()->forServer()->create();
    $server = Server::factory()->create(['ShardPublicKey' => 'test public key']);
    $identity = [
        'AttachedOnIdentifier' => strtoupper($server->getKey()),
        'AttachedOn' => 'Server',
        'AttachedDataType' => $definition->getKey(),
    ];
    $bearer = $this->mock(BearerTokenService::class);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('account')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'],
        'Permissions' => [],
    ]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'],
        'Permissions' => ['AttachableData.Manage'],
    ]);

    $this->postJson('/api/v1/attachable-data/attach', $identity + ['AttachedData' => 'example'])->assertForbidden();
    $this->withToken('account')->postJson('/api/v1/attachable-data/create-data', $identity + ['AttachedData' => 'example'])->assertForbidden();
    $this->withToken('attachment-manager')->getJson('/api/v1/attachable-data/attach')->assertMethodNotAllowed();

    $this->postJson('/api/v1/attachable-data/attach', $identity + ['AttachedData' => 'example'])
        ->assertCreated()
        ->assertJsonPath('attached_data.AttachedOn', 'Server')
        ->assertJsonPath('attached_data.AttachedOnIdentifier', $server->getKey());

    expect(AttachedData::query()->firstOrFail()->attachedOn->is($server))->toBeTrue()
        ->and(AttachedData::query()->with('attachedOn')->firstOrFail()->attachedOn->is($server))->toBeTrue()
        ->and(Server::query()->with('attachedData')->findOrFail($server->getKey())->attachedData)->toHaveCount(1)
        ->and(Schema::connection('AuthConnection')->hasTable('Shards'))->toBeFalse()
        ->and(Schema::connection('RestrictionsConnection')->hasTable('Authenticatable'))->toBeFalse();
    $this->deleteJson('/api/v1/attachable-data/detach', $identity)->assertOk();
    expect(AttachedData::query()->count())->toBe(0);
});

test('attachments enforce the definition and verify the actual target on temporary writes', function () {
    $definition = AttachableData::factory()->forServer()->create();
    $server = Server::factory()->create(['ShardPublicKey' => 'test public key']);
    $authenticatable = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Account',
    ]);
    $account = Account::query()->create(['AccountIdentifier' => $authenticatable->getKey(), 'Region' => 'Europe']);
    $this->mock(BearerTokenService::class)->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'],
        'Permissions' => ['AttachableData.Manage'],
    ]);
    $this->withToken('attachment-manager');

    $this->postJson('/api/v1/attachable-data/attach', [
        'AttachedOnIdentifier' => $account->getKey(),
        'AttachedOn' => 'Account',
        'AttachedDataType' => $definition->getKey(),
        'AttachedData' => 'example',
    ])->assertUnprocessable()->assertJsonValidationErrors('AttachedOn');

    $data = ['AttachedOn' => 'Server', 'AttachedDataType' => $definition->getKey(), 'TemporarilyAttachedData' => 'example'];
    $this->postJson('/api/v1/attachable-data/attach-temporary', $data + ['AttachedOnIdentifier' => $account->getKey()])->assertNotFound();
    Server::factory()->create([
        'ServerAuthenticatableIdentifier' => $account->getKey(),
        'ShardPublicKey' => 'test public key',
    ]);
    $this->postJson('/api/v1/attachable-data/attach-temporary', $data + ['AttachedOnIdentifier' => $account->getKey()])->assertNotFound();
    $id = $this->postJson('/api/v1/attachable-data/attach-temporary', $data + ['AttachedOnIdentifier' => $server->getKey()])
        ->assertCreated()->json('temporary_attached_data.TemporarilyAttachedDataIdentifier');

    $this->putJson('/api/v1/attachable-data/update-temporary', [
        'TemporarilyAttachedDataIdentifier' => $id,
        'TemporarilyAttachedData' => 'updated',
    ])->assertOk()->assertJsonPath('temporary_attached_data.TemporarilyAttachedData', 'updated');

    $server->bIsActive = false;
    $server->save();
    $this->putJson('/api/v1/attachable-data/update-temporary', [
        'TemporarilyAttachedDataIdentifier' => $id,
        'TemporarilyAttachedData' => 'changed',
    ])->assertNotFound();
    expect(TemporarilyAttachedData::query()->findOrFail($id)->TemporarilyAttachedData)->toBe('updated');
    $this->getJson('/api/v1/attachable-data/lookup-temporary')->assertOk()->assertJsonCount(0, 'temporary_attached_data');
});

test('attachment lookups hide server definitions and values without explicit authority', function () {
    $server = Server::factory()->create(['ShardPublicKey' => 'test public key']);
    $attached = AttachedData::factory()->forServer($server)->create();
    $temporary = TemporarilyAttachedData::factory()->forServer($server)->create();
    $mixedDefinition = AttachableData::factory()->create(['AttachableForType' => 'Account,Server', 'AccessType' => 'PublicAvailable']);
    $mixedAttachment = AttachedData::factory()->forServer($server)->create(['AttachedDataType' => $mixedDefinition->getKey()]);
    $public = AttachedData::factory()->create([
        'AttachedDataType' => AttachableData::factory()->create(['AccessType' => 'PublicAvailable'])->getKey(),
    ]);
    $invalid = AttachedData::factory()->create(['AttachedDataType' => $attached->AttachedDataType]);
    AttachedData::factory()->forServer($server)->create(['AttachedDataType' => $public->AttachedDataType]);
    $unregistered = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Application',
    ]);
    AttachedData::factory()->forServer($server)->create([
        'AttachedOnIdentifier' => $unregistered->getKey(),
        'AttachedDataType' => $attached->AttachedDataType,
    ]);

    expect($invalid->attachedOn->attachedData()->count())->toBe(0)
        ->and($server->attachedData()->count())->toBe(2);

    $this->mock(BearerTokenService::class)->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'],
        'Permissions' => ['AttachableData.Manage'],
    ]);
    $this->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $attached->AttachedDataType]))->assertNotFound();
    $this->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $mixedDefinition->getKey()]))
        ->assertOk()->assertJsonCount(0, 'attached_data');
    $this->getJson('/api/v1/attachable-data/lookup-temporary')->assertOk()->assertJsonCount(0, 'temporary_attached_data');
    $this->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $public->AttachedDataType]))
        ->assertOk()->assertJsonPath('attached_data.0.AttachedDataIdentifier', $public->getKey());

    $this->withToken('attachment-manager')->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $attached->AttachedDataType]))
        ->assertOk()->assertJsonPath('attached_data.0.AttachedDataIdentifier', $attached->getKey())->assertJsonCount(1, 'attached_data')
        ->assertJsonMissing(['AttachedDataIdentifier' => $invalid->getKey()]);
    $this->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $mixedDefinition->getKey()]))
        ->assertOk()->assertJsonPath('attached_data.0.AttachedDataIdentifier', $mixedAttachment->getKey());
    $this->getJson('/api/v1/attachable-data/lookup-temporary')->assertOk()
        ->assertJsonPath('temporary_attached_data.0.TemporarilyAttachedDataIdentifier', $temporary->getKey());

    $server->authenticatable->delete();
    $this->getJson('/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $attached->AttachedDataType]))
        ->assertOk()->assertJsonCount(0, 'attached_data');
    $this->getJson('/api/v1/attachable-data/lookup-temporary')->assertOk()->assertJsonCount(0, 'temporary_attached_data');
});

test('generic reads and writes respect the configured attachment policy', function () {
    $private = AttachedData::factory()->create();
    $lookup = '/api/v1/attachable-data/lookup?'.http_build_query(['AttachableDataName' => $private->AttachedDataType]);
    $this->mock(BearerTokenService::class)->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'],
        'Permissions' => ['AttachableData.Manage'],
    ]);
    $this->getJson($lookup)->assertNotFound();
    $this->withToken('attachment-manager')->getJson($lookup)->assertOk()
        ->assertJsonPath('permissions.can_manage', true)->assertJsonCount(1, 'attached_data');
    $definition = AttachableData::query()->findOrFail($private->AttachedDataType);
    $definition->forceFill(['AuthenticationType' => 'NeedsApproval', 'AuthenticationAndOrApprovalOn' => 'Execute,Update'])->save();
    $this->getJson($lookup)->assertOk()->assertJsonCount(0, 'attached_data')->assertJsonPath('permissions.can_update_value', false);
    $data = $private->only(['AttachedOn', 'AttachedOnIdentifier', 'AttachedDataType']);
    $this->postJson('/api/v1/attachable-data/attach', $data + ['AttachedData' => 'changed'])->assertForbidden();
    expect($private->refresh()->AttachedData)->not->toBe('changed');
});
