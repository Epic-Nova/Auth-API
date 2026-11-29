<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\Permission;
use App\Services\BearerTokenService;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function (): void {
    $database = [
        'driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true,
    ];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'deployment-test'])->all(),
    ]);
    foreach ([
        '2026_05_18_230606_create_authenticatable_table.php', '2026_05_18_230608_create_accounts_table.php',
        '2026_05_18_230609_create_profiles_table.php', '2026_05_18_230621_create_issued_tokens_table.php',
    ] as $file) {
        (require database_path('migrations/AuthConnection/'.$file))->up();
    }
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45][0-5]_*.php')) as $migration) {
            (require $migration)->up();
        }
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23064[6-9]_*.php')) as $migration) {
            (require $migration)->up();
        }
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });

    $this->credential = tempnam(sys_get_temp_dir(), 'nova-gateway-verifier');
    $this->secret = Str::random(43);
    file_put_contents($this->credential, $this->secret.PHP_EOL);
    config(['infrastructure.workload_verifier_token_file' => $this->credential]);
});

afterEach(function (): void {
    unlink($this->credential);
});

test('refresh rotates a registered session once and applies current grants', function (): void {
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
    $issuer = new class
    {
        use IssuedTokenTrait, LoginTokenTrait;
    };
    $subject = ['authenticatable_id:'.$identifier, 'account_id:'.$identifier];
    $pair = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], [], ['removed-role'], $subject, 3600);
    $endpoint = '/api/v1/authentication/refresh';

    $this->withToken($pair['access_token'])->postJson($endpoint)->assertUnauthorized();
    IssuedToken::query()->whereKey($pair['access_token_jti'])->update(['TokenExpiry' => now()->subSecond()]);
    $next = $this->withToken($pair['refresh_token'])->postJson($endpoint)
        ->assertOk()->assertHeader('Cache-Control', 'no-store, private')->json();

    expect($next['refresh_token_jti'])->not->toBe($pair['refresh_token_jti'])
        ->and(IssuedToken::query()->findOrFail($pair['access_token_jti'])->TokenState)->toBe('Revoked')
        ->and(app(BearerTokenService::class)->resolvePayloadFromBearer($next['access_token'])['Roles'])->toBe([]);
    $this->withToken($pair['refresh_token'])->postJson($endpoint)->assertUnauthorized();
    $this->withToken($next['access_token'])->postJson('/api/v1/authentication/logout')->assertOk();
    $this->withToken($next['refresh_token'])->postJson($endpoint)->assertUnauthorized();
    expect(IssuedToken::query()->count())->toBe(2);
});

test('deployment verification requires an active account token and each live grant for the exact branch', function (): void {
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);
    $account = Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
    $permissions = ['com.epicnova.permissions.deployments.gateway_bypass', 'com.epicnova.permissions.environments.development',
        'com.epicnova.permissions.deployments.testing'];
    $issuer = new class
    {
        use IssuedTokenTrait;
        use LoginTokenTrait;
    };
    $subjects = ['authenticatable_id:'.$identifier, 'account_id:'.$identifier];
    $tokens = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], $permissions, [], $subjects, 3600);
    $unscoped = $issuer->generateTokenPair(['com.epicnova.shard.core'], [], [$permissions[0]], [], $subjects, 3600);
    $foreignAudience = $issuer->generateTokenPair(['com.epicnova.cdn'], [], $permissions, [], $subjects, 3600);
    $input = ['instance_id' => 'local-auth-1', 'environment' => 'development', 'deployment' => 'testing'];
    $endpoint = '/api/v1/internal/deployment/verify';
    $headers = ['X-Infra-Authority' => $this->secret, 'Authorization' => 'Bearer '.$tokens['access_token']];

    $this->postJson($endpoint, $input, ['Authorization' => $headers['Authorization']])->assertForbidden();
    $this->postJson($endpoint, $input, ['X-Infra-Authority' => $this->secret])->assertUnauthorized();
    $this->postJson($endpoint, $input, $headers)->assertForbidden();
    foreach ($permissions as $permission) {
        Permission::query()->create(['PermissionIdentifier' => $permission]);
        AuthenticatablePermissionReference::query()->create([
            'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => $identifier,
            'PermissionIdentifier' => $permission,
        ]);
    }
    $this->postJson($endpoint, $input, $headers)->assertOk()->assertExactJson(['allowed' => true]);
    $this->postJson($endpoint, [...$input, 'environment' => 'staging'], $headers)->assertForbidden();
    $this->postJson($endpoint, [...$input, 'deployment' => 'release'], $headers)->assertForbidden();
    $this->postJson($endpoint, [...$input, 'instance_id' => 'other.auth-api'], $headers)->assertUnprocessable();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$unscoped['access_token']])->assertForbidden();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$foreignAudience['access_token']])->assertUnauthorized();
    $this->postJson($endpoint, $input, [...$headers, 'Authorization' => 'Bearer '.$tokens['refresh_token']])->assertUnauthorized();

    Permission::query()->whereKey($permissions[1])->update(['bIsActive' => false]);
    $this->postJson($endpoint, $input, $headers)->assertForbidden();
    $account->forceFill(['ClosedAt' => now()])->save();
    $this->postJson($endpoint, $input, $headers)->assertUnauthorized();
});
