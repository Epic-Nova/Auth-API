<?php

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Services\BearerTokenService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

test('session administration returns bounded metadata and only revokes selected access sessions', function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();
        (require database_path('migrations/AuthConnection/2026_05_18_230621_create_issued_tokens_table.php'))->up();
    });
    $account = (string) Str::uuid();
    $other = (string) Str::uuid();
    foreach ([$account, $other] as $identity) {
        Authenticatable::query()->create(['AuthenticatableIdentifier' => $identity, 'AuthenticatableType' => 'Account']);
    }

    $access = IssuedToken::query()->create([
        'IssuedToAuthenticatable' => $account, 'IssuedTokenJTI' => 'access-fixture', 'IssuedRefreshTokenJTI' => 'refresh-fixture',
        'TokenType' => 'Access', 'TokenState' => 'Active', 'TokenExpiry' => now()->addHour(), 'TokenPayload' => '{"claims":"fixture"}',
    ]);
    $workload = IssuedToken::query()->create([
        'IssuedToAuthenticatable' => $account, 'IssuedTokenJTI' => 'workload-fixture', 'TokenType' => IssuedToken::WORKLOAD_TYPE,
        'TokenState' => 'Active', 'TokenExpiry' => now()->addHour(), 'TokenPayload' => '{}',
    ]);
    $otherAccess = IssuedToken::query()->create([
        'IssuedToAuthenticatable' => $other, 'IssuedTokenJTI' => 'other-fixture', 'TokenType' => 'Access',
        'TokenState' => 'Active', 'TokenExpiry' => now()->addHour(), 'TokenPayload' => '{}',
    ]);
    $this->mock(BearerTokenService::class)
        ->shouldReceive('resolvePayloadFromBearer')->with('session-admin')->andReturn(['Permissions' => ['Auth.Session.Manage']]);
    $this->withToken('session-admin');
    $base = '/api/v1/authentication';

    $this->getJson($base.'/lookup-issued-tokens')->assertUnprocessable();
    $this->getJson($base.'/lookup-issued-tokens?authenticatable_identifier='.$account.'&per_page=101')->assertUnprocessable();
    $this->getJson($base.'/lookup-issued-tokens?authenticatable_identifier='.$account.'&per_page=1')
        ->assertOk()->assertJsonCount(1, 'issued_tokens')
        ->assertJsonPath('issued_tokens.0.IssuedTokenJTI', $access->getKey())
        ->assertJsonPath('issued_tokens.0.TokenState', 'Active')
        ->assertJsonMissingPath('issued_tokens.0.TokenPayload')
        ->assertJsonMissingPath('issued_tokens.0.IssuedRefreshTokenJTI')
        ->assertJsonPath('pagination', ['page' => 1, 'per_page' => 1, 'total' => 1]);

    $this->deleteJson($base.'/revoke-issued-token', ['jti' => $workload->getKey()])->assertNotFound();
    $this->deleteJson($base.'/revoke-all-issued-tokens')->assertUnprocessable();
    expect($access->refresh()->TokenState)->toBe('Active');

    $this->deleteJson($base.'/revoke-all-issued-tokens', ['authenticatable_identifier' => $account])->assertOk();
    expect($access->refresh()->TokenState)->toBe('Revoked')
        ->and($workload->refresh()->TokenState)->toBe('Active')
        ->and($otherAccess->refresh()->TokenState)->toBe('Active');

    $this->deleteJson($base.'/revoke-issued-token', ['jti' => $otherAccess->getKey()])->assertOk();
    expect($otherAccess->refresh()->TokenState)->toBe('Revoked');
});
