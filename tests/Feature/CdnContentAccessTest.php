<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\NativeDeviceGrant;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Services\Authentication\NativeDeviceAuthorization;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\CdnContentAccess;
use App\Services\NetworkApplicationOwnership;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Cache\DatabaseLock;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    config(['database.connections.RestrictionsConnection' => config('database.connections.AuthConnection')]);
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230609_create_profiles_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_07_23_000005_add_application_owner_to_authenticatable.php',
            '2026_11_02_184812_create_cdn_read_policies_table.php',
        ] as $file) {
            (require database_path('migrations/AuthConnection/'.$file))->up();
        }
    });

    $this->cdnAuthority = Str::random(43);
    $this->cdnCredential = tempnam(sys_get_temp_dir(), 'nova-cdn-authority');
    file_put_contents($this->cdnCredential, $this->cdnAuthority.PHP_EOL);
    config([
        'infrastructure.cdn_verifier_token_file' => $this->cdnCredential,
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'cdn-test'])->all(),
    ]);
});

afterEach(function (): void {
    unlink($this->cdnCredential);
});

function cdnReadAccount(): Account
{
    $identifier = fake()->uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);

    return Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
}

function cdnReadToken(
    Account $account,
    array $scopes = [CdnContentAccess::CAPABILITY],
    array $audiences = [CdnContentAccess::AUDIENCE],
    array $roles = ['com.epicnova.roles.admin'],
): array {
    $issuer = new class
    {
        use IssuedTokenTrait;
        use LoginTokenTrait;
    };

    return $issuer->generateTokenPair(
        $audiences, $scopes, [], $roles,
        ['authenticatable_id:'.$account->getKey(), 'account_id:'.$account->getKey()], 3600,
    );
}

function cdnReadAsset(string $reference): array
{
    return [
        'reference' => $reference,
        'version' => '2.1.0-beta.2+abi',
        'environment' => 'staging',
        'deployment' => 'beta',
        'sha256' => str_repeat('c', 64),
    ];
}

function cdnReadPolicy(array $asset, array $grants = [], bool $allowAuthenticated = false, bool $revoke = false): int
{
    $file = tempnam(sys_get_temp_dir(), 'nova-cdn-policy');
    file_put_contents($file, json_encode($asset + ['grant_accounts' => $grants, 'allow_authenticated' => $allowAuthenticated], JSON_THROW_ON_ERROR));

    try {
        $command = test()->artisan('nova:set-cdn-read-policy', ['policy-file' => $file, '--revoke' => $revoke]);

        return $command->run();
    } finally {
        unlink($file);
    }
}

function verifyCdnRead(array $input = [], ?string $token = null, ?string $authority = null, string $query = ''): TestResponse
{
    $headers = [];
    if ($authority !== null) {
        $headers['X-Infra-Authority'] = $authority;
    }
    if ($token !== null) {
        $headers['Authorization'] = 'Bearer '.$token;
    }

    return test()->postJson('/api/v1/internal/cdn/verify'.$query, $input + ['capability' => CdnContentAccess::CAPABILITY], $headers);
}

function verifyCdnBatch(array $assets, ?string $token = null, ?string $authority = null): TestResponse
{
    $headers = [];
    if ($authority !== null) {
        $headers['X-Infra-Authority'] = $authority;
    }
    if ($token !== null) {
        $headers['Authorization'] = 'Bearer '.$token;
    }

    return test()->postJson('/api/v1/internal/cdn/verify-batch', ['capability' => CdnContentAccess::CAPABILITY, 'assets' => $assets], $headers);
}

function cdnRestrictionsDatabase(): void
{
    config(['database.connections.RestrictionsConnection' => [
        'driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true,
    ]]);
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306*.php')) as $migration) {
            (require $migration)->up();
        }
    });
}

function assignCdnNetworkAdmin(Account $account): AuthenticatableRoleReference
{
    $role = Role::query()->firstOrCreate(['RoleIdentifier' => NetworkApplicationOwnership::ROLE]);

    return AuthenticatableRoleReference::query()->create([
        'AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account->getKey(),
        'RoleIdentifier' => $role->getKey(),
    ]);
}

test('requires both a current registry token for CDN and a grant for an exact private CDN asset', function () {
    $owner = cdnReadAccount();
    $explicit = cdnReadAccount();
    $other = cdnReadAccount();
    $ownerToken = cdnReadToken($owner);
    $grantToken = cdnReadToken($explicit);
    $otherToken = cdnReadToken($other);
    $asset = cdnReadAsset('cdn:Private:Account/'.$owner->getKey().'/character.bin');
    $allow = ['allowed' => true, 'token_allowed' => true, 'resource_allowed' => true];

    verifyCdnRead($asset, $ownerToken['access_token'], $this->cdnAuthority)->assertForbidden()
        ->assertExactJson(['allowed' => false, 'token_allowed' => true, 'resource_allowed' => false]);
    expect(cdnReadPolicy($asset, [$explicit->getKey()]))->toBe(0);
    expect(cdnReadPolicy($asset, [$explicit->getKey()]))->toBe(0);
    verifyCdnRead($asset, $ownerToken['access_token'])->assertForbidden();
    verifyCdnRead($asset, null, $this->cdnAuthority)->assertUnauthorized();
    verifyCdnRead($asset, $ownerToken['refresh_token'], $this->cdnAuthority)->assertUnauthorized();
    verifyCdnRead($asset, $ownerToken['access_token'], $this->cdnAuthority)->assertOk()->assertExactJson($allow)
        ->assertHeader('Cache-Control', 'no-store, private');
    verifyCdnRead($asset, $grantToken['access_token'], $this->cdnAuthority)->assertOk()->assertExactJson($allow);
    verifyCdnRead($asset, $otherToken['access_token'], $this->cdnAuthority)->assertForbidden()->assertJsonPath('resource_allowed', false);

    $wrongAud = cdnReadToken($owner, audiences: ['com.epicnova.shard.core']);
    $wrongScope = cdnReadToken($owner, scopes: []);
    foreach ([$wrongAud, $wrongScope] as $mismatch) {
        verifyCdnRead($asset, $mismatch['access_token'], $this->cdnAuthority)->assertForbidden()
            ->assertExactJson(['allowed' => false, 'token_allowed' => false, 'resource_allowed' => true]);
    }

    foreach (['sha256' => str_repeat('a', 64), 'version' => '2.1.1', 'environment' => 'production', 'deployment' => 'release'] as $key => $value) {
        verifyCdnRead(array_replace($asset, [$key => $value]), $ownerToken['access_token'], $this->cdnAuthority)
            ->assertForbidden()->assertJsonPath('resource_allowed', false);
    }
    IssuedToken::query()->whereKey($grantToken['access_token_jti'])->update(['TokenState' => 'Revoked']);
    verifyCdnRead($asset, $grantToken['access_token'], $this->cdnAuthority)->assertUnauthorized();

    expect(cdnReadPolicy($asset, revoke: true))->toBe(0);
    verifyCdnRead($asset, $ownerToken['access_token'], $this->cdnAuthority)->assertForbidden()->assertJsonPath('resource_allowed', false);
});

test('resolves current Profile and Application ownership and closes access when namespaces become inactive', function () {
    $owner = cdnReadAccount();
    $other = cdnReadAccount();
    $token = cdnReadToken($owner)['access_token'];
    $grantToken = cdnReadToken($other)['access_token'];
    $profile = Profile::query()->create([
        'ProfileIdentifier' => (string) Str::ulid(),
        'ProfileName' => 'private-profile',
        'ProfileHashtagIdentifier' => 'test',
        'ProfileNickname' => 'Private Profile',
        'AccountIdentifier' => $owner->getKey(),
    ]);
    $app = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Application']);
    $app->forceFill(['ApplicationOwnerAccountIdentifier' => $owner->getKey()])->save();
    $profileAsset = cdnReadAsset('cdn:Account/'.$owner->getKey().'/:Private:Profile/'.$profile->getKey().'/:Application/'.$app->getKey().'/avatar.webp');
    $appAsset = cdnReadAsset('cdn:Private:Application/'.$app->getKey().'/thumbnail.webp');
    $otherProfileAsset = cdnReadAsset(str_replace($owner->getKey(), $other->getKey(), $profileAsset['reference']));

    expect(cdnReadPolicy($otherProfileAsset))->toBe(1);
    expect(cdnReadPolicy($profileAsset, [$other->getKey()]))->toBe(0);
    expect(cdnReadPolicy($appAsset, [$other->getKey()]))->toBe(0);
    verifyCdnRead($profileAsset, $token, $this->cdnAuthority)->assertOk();
    verifyCdnRead($appAsset, $token, $this->cdnAuthority)->assertOk();
    $profile->forceFill(['ProfileStatus' => 'Suspended'])->save();
    verifyCdnRead($profileAsset, $grantToken, $this->cdnAuthority)->assertForbidden()->assertJsonPath('resource_allowed', false);
    $app->delete();
    verifyCdnRead($appAsset, $grantToken, $this->cdnAuthority)->assertForbidden()->assertJsonPath('resource_allowed', false);
    $owner->forceFill(['ClosedAt' => now()])->save();
    verifyCdnRead($profileAsset, $token, $this->cdnAuthority)->assertUnauthorized();
});

test('limits authenticated-wide access to explicit Protected policy and rejects noncanonical or ambiguous tuples', function () {
    $account = cdnReadAccount();
    $token = cdnReadToken($account)['access_token'];
    $asset = cdnReadAsset('cdn:Protected/guide.json');
    $privateAsset = cdnReadAsset('cdn:Private:Account/'.$account->getKey().'/guide.json');

    expect(cdnReadPolicy($privateAsset, allowAuthenticated: true))->toBe(1);
    expect(cdnReadPolicy($asset))->toBe(0);
    verifyCdnRead($asset, $token, $this->cdnAuthority)->assertForbidden()->assertJsonPath('resource_allowed', false);
    expect(cdnReadPolicy($asset, allowAuthenticated: true))->toBe(0);
    verifyCdnRead($asset, $token, $this->cdnAuthority)->assertOk();

    $firstParty = $this->cdnAuthority;
    verifyCdnRead($asset + ['owner' => $account->getKey()], $token, $firstParty)->assertUnprocessable();
    verifyCdnRead($asset, $token, $firstParty, '?deployment=release')->assertUnprocessable();
    foreach (['cdn:Protected/../guide.json', 'cdn:Protected/%2fguide.json', 'cdn:Private/guide.json', 'cdn:Public/guide.json', ' cdn:Protected/guide.json'] as $badReference) {
        verifyCdnRead(array_replace($asset, ['reference' => $badReference]), $token, $firstParty)->assertUnprocessable();
    }
    config(['infrastructure.cdn_verifier_token_file' => null, 'infrastructure.workload_verifier_token_file' => $this->cdnCredential]);
    verifyCdnRead($asset, $token, $firstParty)->assertForbidden();
});

test('Portal CDN policy management requires live permission, namespace ownership, and exact existing digest', function (): void {
    cdnRestrictionsDatabase();
    (require database_path('migrations/AuthConnection/2026_07_23_000001_create_oauth_clients_table.php'))->up();
    $account = cdnReadAccount();
    $other = cdnReadAccount();
    $clientId = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $clientId, 'AuthenticatableType' => 'Application']);
    $client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => $clientId,
        'ClientName' => 'Test confidential Portal',
        'ClientSecretHash' => 'not-used-to-mint-direct-test-token',
        'IsActive' => true,
        'AllowedAudiences' => [PortalAccountAccess::AUDIENCE],
        'AllowedScopes' => ['portal.network.read'],
        'AccessTokenTtlSeconds' => 300,
    ]);
    $file = tempnam(sys_get_temp_dir(), 'portal-client-id');
    file_put_contents($file, $clientId);
    $prior = getenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE');
    putenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$file);
    try {
        $asset = cdnReadAsset('cdn:Private:Account/'.$account->getKey().'/mesh.bin');
        $foreign = cdnReadAsset('cdn:Private:Account/'.$other->getKey().'/mesh.bin');
        expect(cdnReadPolicy($asset))->toBe(0)->and(cdnReadPolicy($foreign))->toBe(0);

        $issuer = app(PortalAccountAccess::class);
        $identity = $account->authenticatable;
        $denied = $issuer->issue($identity, $client);
        $endpoint = '/api/v1/cdn/read-policies';
        $this->withToken($denied['access_token'])->getJson($endpoint.'?'.http_build_query($asset))->assertForbidden();
        verifyCdnRead($asset, $denied['access_token'], $this->cdnAuthority)->assertForbidden()->assertJsonPath('token_allowed', false);
        foreach ([CdnContentAccess::PORTAL_READ, CdnContentAccess::PORTAL_MANAGE_POLICY] as $permission) {
            Permission::query()->create(['PermissionIdentifier' => $permission]);
            AuthenticatablePermissionReference::query()->create([
                'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
                'AuthenticatableIdentifier' => $account->getKey(),
                'PermissionIdentifier' => $permission,
            ]);
        }

        $token = $issuer->issue($identity, $client);
        verifyCdnRead($asset, $token['access_token'], $this->cdnAuthority)->assertOk();
        $this->withToken($token['access_token'])->getJson($endpoint.'?'.http_build_query($asset))
            ->assertOk()->assertJsonPath('policy.grant_accounts', []);
        $this->getJson($endpoint.'?'.http_build_query($foreign))->assertNotFound();
        $commands = ['grant_accounts' => [$other->getKey()], 'allow_authenticated' => false];
        $this->putJson($endpoint, $asset + $commands)->assertUnprocessable();
        $this->putJson($endpoint, array_replace($asset, ['sha256' => str_repeat('d', 64)]) + $commands + ['confirm' => true])->assertNotFound();
        $this->putJson($endpoint, $asset + $commands + ['confirm' => true])
            ->assertOk()->assertJsonPath('policy.grant_accounts.0', $other->getKey());

        Permission::query()->whereKey(CdnContentAccess::PORTAL_MANAGE_POLICY)->update(['bIsActive' => false]);
        $this->deleteJson($endpoint, $asset + ['confirm' => true])->assertForbidden();
        Permission::query()->whereKey(CdnContentAccess::PORTAL_MANAGE_POLICY)->update(['bIsActive' => true]);
        $this->deleteJson($endpoint, $asset + ['confirm' => true])->assertOk()->assertJsonPath('status', 'revoked');
        $this->getJson($endpoint.'?'.http_build_query($asset))->assertNotFound();
        Permission::query()->whereKey(CdnContentAccess::PORTAL_READ)->update(['bIsActive' => false]);
        $role = assignCdnNetworkAdmin($account);
        $admin = $issuer->issue($identity, $client)['access_token'];
        verifyCdnBatch([$asset, $foreign], $admin, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [true, true]]);
        verifyCdnRead($foreign, $admin, $this->cdnAuthority)->assertOk()->assertJsonPath('allowed', true);
        $role->delete();
        verifyCdnBatch([$asset, $foreign], $admin, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false]]);
    } finally {
        putenv($prior === false ? 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE' : 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$prior);
        unlink($file);
    }
});

test('bounded CDN browse authorization preserves candidate order and shares exact file ACL', function (): void {
    $owner = cdnReadAccount();
    $member = cdnReadAccount();
    $asset = cdnReadAsset('cdn:Private:Account/'.$owner->getKey().'/folder/mesh.bin');
    $hidden = cdnReadAsset('cdn:Private:Account/'.$owner->getKey().'/folder/hidden.bin');
    $protected = cdnReadAsset('cdn:Protected/folder/about.txt');
    $wrongDigest = array_replace($asset, ['sha256' => str_repeat('d', 64)]);
    $public = cdnReadAsset('cdn:Public/folder/readme.txt');
    expect(cdnReadPolicy($asset, [$member->getKey()]))->toBe(0)
        ->and(cdnReadPolicy($protected, allowAuthenticated: true))->toBe(0);
    $token = cdnReadToken($member)['access_token'];
    $unscoped = cdnReadToken($owner, scopes: [])['access_token'];
    $page = [$protected, $hidden, $asset, $wrongDigest];

    verifyCdnBatch($page, $token)->assertForbidden()->assertExactJson(['allowed' => []]);
    verifyCdnBatch($page, authority: $this->cdnAuthority)->assertUnauthorized()->assertExactJson(['allowed' => []]);
    verifyCdnBatch($page, $unscoped, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false, false, false]]);
    verifyCdnBatch($page, $token, $this->cdnAuthority)->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertExactJson(['allowed' => [true, false, true, false]]);
    verifyCdnRead($asset, $token, $this->cdnAuthority)->assertOk();
    verifyCdnRead($wrongDigest, $token, $this->cdnAuthority)->assertForbidden();
    verifyCdnBatch([$asset, $public], $token, $this->cdnAuthority)->assertUnprocessable()->assertExactJson(['allowed' => []]);
    verifyCdnBatch(array_fill(0, 32, $asset), $token, $this->cdnAuthority)->assertOk()->assertJsonCount(32, 'allowed');
    verifyCdnBatch(array_fill(0, 33, $asset), $token, $this->cdnAuthority)->assertUnprocessable()->assertExactJson(['allowed' => []]);
    verifyCdnBatch([], $token, $this->cdnAuthority)->assertUnprocessable();
});

test('native device approval binds PKCE, consumes the grant once, and preserves live CDN authorization', function (): void {
    cdnRestrictionsDatabase();
    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName')->primary();
        $table->string('AttachableDataCategory');
        $table->string('AccessType');
        $table->text('EndpointDiscoveryMetadata')->nullable();
    });
    foreach ([
        '2026_07_23_000001_create_oauth_clients_table.php',
        '2026_11_29_110000_create_native_device_grants_table.php',
        '2026_11_29_110001_add_native_device_wait_support.php',
    ] as $file) {
        (require database_path('migrations/AuthConnection/'.$file))->up();
    }
    $this->freezeTime();
    $uri = 'http://127.0.0.1:4321/network/device/';
    config(['native-login.verification_uri' => $uri, 'app.key' => Str::random(48)]);
    $account = cdnReadAccount();
    $foreign = cdnReadAccount();
    $grantRole = assignCdnNetworkAdmin($account);
    $clientId = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $clientId, 'AuthenticatableType' => 'Application']);
    $client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => $clientId,
        'ClientName' => 'Test confidential Portal',
        'ClientSecretHash' => 'not-used-to-mint-direct-test-token',
        'IsActive' => true,
        'AllowedAudiences' => [PortalAccountAccess::AUDIENCE],
        'AllowedScopes' => ['portal.network.read'],
        'AccessTokenTtlSeconds' => 300,
    ]);
    $clientFile = tempnam(sys_get_temp_dir(), 'native-portal-client');
    file_put_contents($clientFile, $clientId);
    $prior = getenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE');
    putenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$clientFile);
    try {
        $portal = app(PortalAccountAccess::class)->issue($account->authenticatable, $client)['access_token'];
        $prefix = '/api/v1/native-login/';
        $verifier = Str::random(64);
        $start = [
            'client_id' => NativeOperatorAccess::CLIENT,
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ];
        $this->postJson($prefix.'device-authorization', array_replace($start, ['code_challenge_method' => 'plain']))
            ->assertStatus(400)->assertJsonPath('error', 'invalid_request');
        $device = $this->postJson($prefix.'device-authorization', $start)->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('verification_uri', $uri)->assertJsonPath('expires_in', 600)->assertJsonPath('interval', 5)
            ->assertJsonMissingPath('verification_uri_complete')->json();
        $storedGrant = NativeDeviceGrant::query()->sole();
        expect($storedGrant->DeviceCodeHash)->toBe(hash('sha256', $device['device_code']))
            ->and($storedGrant->UserCodeHash)->not->toContain($device['user_code']);
        $poll = ['client_id' => NativeOperatorAccess::CLIENT, 'device_code' => $device['device_code'], 'code_verifier' => $verifier];
        $confirm = ['user_code' => $device['user_code'], 'decision' => 'approve'];
        $this->postJson($prefix.'device-token', $poll + ['wait_seconds' => 21])->assertStatus(400)->assertJsonPath('error', 'invalid_request');
        $this->postJson($prefix.'device-token', $poll + ['wait_seconds' => '20'])->assertStatus(400)->assertJsonPath('error', 'invalid_request');
        $this->postJson($prefix.'device-token', array_replace($poll, ['code_verifier' => Str::random(64)]) + ['wait_seconds' => 20])
            ->assertStatus(400)->assertExactJson(['error' => 'invalid_grant']);
        $this->postJson($prefix.'device-token', $poll + ['wait_seconds' => 1])
            ->assertStatus(400)->assertExactJson(['error' => 'authorization_pending']);
        $this->postJson($prefix.'device-token', $poll)->assertStatus(400)->assertExactJson(['error' => 'slow_down']);
        $this->postJson($prefix.'decision', $confirm)->assertUnauthorized();
        $this->withToken(cdnReadToken($account)['access_token'])->postJson($prefix.'decision', $confirm)->assertForbidden();
        $this->travel(10)->seconds();
        $this->withoutToken()->postJson($prefix.'device-token', $poll)
            ->assertStatus(400)->assertExactJson(['error' => 'authorization_pending']);
        $this->withToken($portal)->postJson($prefix.'decision', $confirm)->assertOk()->assertExactJson(['status' => 'approved']);
        $this->postJson($prefix.'decision', $confirm)->assertConflict();
        $this->travel(10)->seconds();
        $credential = $this->withoutToken()->postJson($prefix.'device-token', $poll)->assertOk()
            ->assertJsonPath('token_type', 'Bearer')->assertJsonPath('expires_in', 300)->assertJsonMissingPath('refresh_token')
            ->json('access_token');
        $this->postJson($prefix.'device-token', $poll)->assertStatus(400)->assertExactJson(['error' => 'expired_token']);

        $this->withToken($credential)->getJson('/api/v1/discovery/endpoints')->assertOk();
        $this->getJson('/api/v1/discovery/endpoints?dashboard=storage')->assertUnauthorized();
        $this->getJson('/api/v1/storage/status')->assertUnauthorized();
        $this->postJson($prefix.'decision', $confirm)->assertUnauthorized();
        $asset = cdnReadAsset('cdn:Private:Account/'.$foreign->getKey().'/mesh.bin');
        verifyCdnBatch([$asset], $credential, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [true]]);
        verifyCdnRead($asset, $credential)->assertForbidden();
        $grantRole->delete();
        verifyCdnBatch([$asset], $credential, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false]]);

        $operator = IssuedToken::query()->where('IssuedToAuthenticatable', $account->getKey())->get()
            ->first(fn (IssuedToken $token): bool => (json_decode($token->TokenPayload, true)['token_use'] ?? null) === NativeOperatorAccess::USE);
        expect($operator)->not->toBeNull();
        $operator->update(['TokenState' => 'Revoked']);
        $this->withToken($credential)->getJson('/api/v1/discovery/endpoints')->assertUnauthorized();

        $leasedDevice = $this->withoutToken()->postJson($prefix.'device-authorization', $start)->assertOk()->json();
        $leasedPoll = array_replace($poll, ['device_code' => $leasedDevice['device_code']]);
        $connection = DB::connection('AuthConnection');
        $lease = new DatabaseLock($connection, 'NativeDeviceWaitLocks', 'grant:'.hash('sha256', $leasedDevice['device_code']), 25);
        expect($lease->get())->toBeTrue();
        try {
            $this->postJson($prefix.'device-token', $leasedPoll + ['wait_seconds' => 20])
                ->assertStatus(400)->assertExactJson(['error' => 'authorization_pending']);
        } finally {
            $lease->release();
        }
        $this->postJson($prefix.'device-token', $leasedPoll + ['wait_seconds' => 20])
            ->assertStatus(400)->assertExactJson(['error' => 'slow_down']);

        $globalDevice = $this->postJson($prefix.'device-authorization', $start)->assertOk()->json();
        $globalPoll = array_replace($poll, ['device_code' => $globalDevice['device_code']]);
        $slots = array_map(fn (int $index) => new DatabaseLock($connection, 'NativeDeviceWaitLocks', 'slot:'.$index, 25), range(0, 3));
        try {
            foreach ($slots as $slot) {
                expect($slot->get())->toBeTrue();
            }
            $this->postJson($prefix.'device-token', $globalPoll + ['wait_seconds' => 20])
                ->assertStatus(400)->assertExactJson(['error' => 'authorization_pending']);
        } finally {
            foreach ($slots as $slot) {
                $slot->release();
            }
        }

        $waitingDevice = $this->postJson($prefix.'device-authorization', $start)->assertOk()->json();
        $waitingPoll = array_replace($poll, ['device_code' => $waitingDevice['device_code']]);
        $portalGrant = IssuedToken::query()->where('IssuedToAuthenticatable', $account->getKey())->get()
            ->first(fn (IssuedToken $token): bool => (json_decode($token->TokenPayload, true)['token_use'] ?? null) === PortalAccountAccess::USE);
        $pending = true;
        DB::listen(function ($query) use (&$pending, $waitingDevice, $portalGrant): void {
            if ($pending && str_contains($query->sql, 'select "State" from "NativeDeviceGrants"')) {
                $pending = false;
                expect(app(NativeDeviceAuthorization::class)->decide($waitingDevice['user_code'], 'approve',
                    json_decode($portalGrant->TokenPayload, true)))->toBeTrue();
            }
        });
        $this->postJson($prefix.'device-token', $waitingPoll + ['wait_seconds' => 1])
            ->assertOk()->assertJsonPath('token_type', 'Bearer');
        expect($pending)->toBeFalse();
        $this->postJson($prefix.'device-token', $waitingPoll)->assertStatus(400)->assertExactJson(['error' => 'expired_token']);
    } finally {
        putenv($prior === false ? 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE' : 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$prior);
        unlink($clientFile);
    }
});

test('network administrator browse and exact reads require both the signed and current role within the CDN audience', function (): void {
    cdnRestrictionsDatabase();
    $administrator = cdnReadAccount();
    $owner = cdnReadAccount();
    $private = cdnReadAsset('cdn:Private:Account/'.$owner->getKey().'/private/mesh.bin');
    $protected = cdnReadAsset('cdn:Protected/private/index.json');
    $roleToken = cdnReadToken($administrator, roles: [NetworkApplicationOwnership::ROLE])['access_token'];
    $wrongAudience = cdnReadToken($administrator, audiences: ['com.epicnova.shard.core'], roles: [NetworkApplicationOwnership::ROLE])['access_token'];
    $ordinary = cdnReadToken($administrator)['access_token'];
    $page = [$private, $protected];

    verifyCdnBatch($page, $roleToken, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false]]);
    $role = assignCdnNetworkAdmin($administrator);
    verifyCdnBatch($page, $ordinary, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false]]);
    verifyCdnBatch($page, $wrongAudience, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false]]);
    verifyCdnBatch($page, $roleToken, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [true, true]]);
    verifyCdnRead($private, $roleToken, $this->cdnAuthority)->assertOk()->assertJsonPath('allowed', true);
    $role->delete();
    verifyCdnBatch($page, $roleToken, $this->cdnAuthority)->assertOk()->assertExactJson(['allowed' => [false, false]]);
    verifyCdnRead($private, $roleToken, $this->cdnAuthority)->assertForbidden();
});
