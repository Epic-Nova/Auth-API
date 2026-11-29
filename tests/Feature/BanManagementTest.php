<?php

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\BearerTokenService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

beforeEach(function () {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('AuthConnection', function (): void {
        (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();
    });
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_230{65[789],700}_*_table.php'), GLOB_BRACE) as $migration) {
            (require $migration)->up();
        }
    });

    $this->actor = (string) Str::uuid();
    $this->account = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $this->account, 'AuthenticatableType' => 'Account']);
    $bearer = $this->mock(BearerTokenService::class);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('ordinary')->andReturn(['Roles' => [], 'sub' => ['authenticatable_id:'.$this->account]]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(['Roles' => ['com.epicnova.roles.admin'], 'sub' => ['authenticatable_id:'.$this->actor]]);
});

test('network administrators manage actual account bans and server-side actor attribution', function () {
    $input = ['authenticatable_identifier' => $this->account, 'ban_reason' => 'Local moderation fixture', 'ban_type' => 'Temporary'];
    $this->withToken('ordinary')->postJson('/api/v1/bans', $input)->assertForbidden();
    $this->withToken('admin')->postJson('/api/v1/bans', $input)->assertUnprocessable()->assertJsonValidationErrors('ban_expires');
    $ban = $this->postJson('/api/v1/bans', $input + ['ban_expires' => now()->addDay()->toIso8601String(), 'BannedBy' => $this->account])
        ->assertCreated()
        ->assertJsonPath('ban.BannedAuthenticatable', $this->account)
        ->assertJsonPath('ban.BannedBy', $this->actor)
        ->json('ban.BanIdentifier');

    expect(BannedAuthenticatable::blocksGlobalAccess($this->account))->toBeTrue();
    $this->getJson('/api/v1/bans/list?authenticatable_identifier='.$this->account)->assertOk()->assertJsonCount(1, 'bans');
    $this->getJson('/api/v1/bans/list?authenticatable_identifier='.$this->actor)->assertOk()->assertJsonCount(0, 'bans');
    $this->patchJson('/api/v1/bans/'.$ban, ['ban_status' => 'Expired'])->assertOk()->assertJsonPath('ban.BanStatus', 'Expired');
    expect(BannedAuthenticatable::blocksGlobalAccess($this->account))->toBeFalse();
    $this->deleteJson('/api/v1/bans/'.$ban)->assertOk();
});

test('a recorded appeal decision and evidence use the migrated columns', function () {
    $this->withToken('admin');
    $ban = $this->postJson('/api/v1/bans', [
        'authenticatable_identifier' => $this->account,
        'ban_reason' => 'Local moderation fixture',
        'ban_type' => 'PermanentWithAppeal',
    ])->assertCreated()->json('ban.BanIdentifier');
    $this->postJson('/api/v1/bans/create-evidence', [
        'ban_identifier' => $ban, 'evidence_uri' => 'file:///private.txt',
    ])->assertUnprocessable()->assertJsonValidationErrors('evidence_uri');
    $evidence = $this->postJson('/api/v1/bans/create-evidence', [
        'ban_identifier' => $ban, 'evidence_uri' => 'https://fixture.example/moderation-record',
    ])->assertCreated()->json('evidence.BannedAuthenticatableEvidenceIdentifier');
    $this->getJson('/api/v1/bans/lookup-evidence?evidence_identifier='.$evidence)->assertOk()->assertJsonPath(
        'evidence.EvidenceURI',
        'https://fixture.example/moderation-record',
    );
    $appeal = $this->postJson('/api/v1/bans/create-appeal', [
        'ban_identifier' => $ban, 'appeal_reason' => 'Review requested',
    ])->assertCreated()->json('appeal.BannedAuthenticatableAppealIdentifier');
    expect(BannedAuthenticatable::blocksGlobalAccess($this->account))->toBeTrue();
    $this->putJson('/api/v1/bans/update-appeal', [
        'appeal_identifier' => $appeal, 'appeal_status' => 'Approved', 'decision_reason' => 'Fixture review completed',
    ])->assertOk()->assertJsonPath('appeal.BanAppealDecisionMadeBy', $this->actor);
    $this->getJson('/api/v1/bans/'.$ban)->assertOk()->assertJsonPath('ban.BanStatus', 'Expired');
    expect(BannedAuthenticatable::blocksGlobalAccess($this->account))->toBeFalse();
});
