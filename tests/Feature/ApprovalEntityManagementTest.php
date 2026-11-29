<?php

use App\Models\Authentication\Authenticatable;
use App\Services\BearerTokenService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

test('an administrator can manage real approval endpoint declarations and identity data', function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        // SQLite preserves the migration's SET values as strings in this isolated fixture.
        Schema::create('ApprovalEntities', function (Blueprint $table): void {
            $table->ulid('ApprovalEntityIdentifier')->primary();
            $table->string('ApprovalEntityAPIURL');
            $table->string('RequestType')->default('GET');
            $table->timestamp('CreatedAt')->useCurrent();
        });
        Schema::create('AttachableData', fn (Blueprint $table) => $table->string('AttachableDataName', 64)->primary());
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230619_create_approval_entity_data_table.php',
            '2026_05_18_230620_create_approval_entity_parameters_table.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });
    $account = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('catalog-member')->andReturn(['Roles' => []]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('approval-admin')->andReturn(['Roles' => ['com.epicnova.roles.admin']]);
    $base = '/api/v1/approval-entities';
    $definition = ['entity_api_url' => 'https://approval.example.test/api/review', 'request_type' => 'POST'];
    $this->withToken('catalog-member')->postJson($base, $definition)->assertForbidden();
    $this->withToken('approval-admin')->postJson($base, [
        ...$definition, 'entity_api_url' => 'https://user:credential@approval.example.test/',
    ])->assertUnprocessable();
    $entity = $this->postJson($base, $definition)->assertCreated()
        ->assertJsonPath('entity.RequestType', 'POST')->json('entity.ApprovalEntityIdentifier');
    expect(Str::isUlid($entity))->toBeTrue();
    $this->getJson($base.'/list')->assertOk()->assertJsonPath('entities.0.ApprovalEntityAPIURL', $definition['entity_api_url']);
    $this->patchJson($base.'/'.$entity, ['request_type' => 'NewBrowserWindow'])->assertOk()->assertJsonPath('entity.RequestType', 'NewBrowserWindow');
    $identity = ['authenticatable_identifier' => $account, 'entity_identifier' => $entity];
    $data = $this->postJson($base.'/create-data', $identity + ['entity_data' => ['approved' => true]])
        ->assertCreated()->json('data.ApprovalEntityDataIdentifier');
    expect(Str::isUlid($data))->toBeTrue();
    $this->postJson($base.'/create-data', $identity + ['entity_data' => ['approved' => true]])->assertConflict();
    $this->putJson($base.'/update-data', ['data_id' => $data, 'entity_data' => ['approved' => false]])->assertOk();
    $this->getJson($base.'/list-data?'.http_build_query($identity))->assertOk()->assertJsonPath('data.0.AuthenticatableData', '{"approved":false}');
    $this->getJson($base.'/'.$entity)->assertOk()->assertJsonMissingPath('entity.approval_entity_data');
    $this->deleteJson($base.'/delete-data', ['data_id' => $data])->assertOk();
    $this->deleteJson($base.'/'.$entity)->assertOk();
});
