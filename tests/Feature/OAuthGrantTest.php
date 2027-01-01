<?php

use App\Http\Controllers\v1\OAuthController;
use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\NetworkApplicationOwnership;
use App\Services\OAuthGrantAccess;
use App\Services\OAuthGrantCatalog;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;

function consentApp(string $audience, array $scopes): OAuthClient
{
    $app = Authenticatable::query()->create(['AuthenticatableIdentifier' => (string) Str::uuid(), 'AuthenticatableType' => 'Application']);

    return OAuthClient::query()->create([
        'OAuthClientIdentifier' => $app->getKey(), 'ClientName' => 'Client '.Str::random(8),
        'ClientSecretHash' => 'never-return-this', 'IsActive' => true, 'AccessTokenTtlSeconds' => 300,
        'AllowedScopes' => $scopes, 'AllowedAudiences' => [$audience],
    ]);
}

function consentIdentity(): Authenticatable
{
    $identity = Authenticatable::query()->create(['AuthenticatableIdentifier' => (string) Str::uuid(), 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $identity->getKey(), 'Region' => 'Europe']);

    return $identity;
}

function consentBearer(?string $request = null, ?Authenticatable $actor = null): string
{
    return app(PortalAccountAccess::class)->issue($actor ?? test()->owner, test()->portal, null, $request)['access_token'];
}

function consentClientBearer(?OAuthClient $client = null, ?array $scopes = null): string
{
    $client ??= test()->appClient;

    return app(OAuthController::class)->generateTokenPair($client->AllowedAudiences, $scopes ?? $client->AllowedScopes,
        [], [], ['client_id:'.$client->getKey()], 300, 0, null, $client->getKey(), 'client_credentials', true)['access_token'];
}

beforeEach(function (): void {
    $db = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config(['database.connections.AuthConnection' => $db, 'database.connections.RestrictionsConnection' => $db,
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'oauth-grant-test'])->all()]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_07_23_000001_create_oauth_clients_table.php',
            '2026_07_23_000005_add_application_owner_to_authenticatable.php',
            '2027_01_01_115359_add_developer_owner_to_oauth_clients.php',
            '2027_01_01_180000_create_oauth_grants_table.php',
        ] as $file) {
            (require database_path('migrations/AuthConnection/'.$file))->up();
        }
    });
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_*.php')) as $file) {
            (require $file)->up();
        }
    });
    $server = Server::factory()->create(['ShardIdentifier' => 'infra.auth-api', 'ShardPublicKey' => 'fixture']);
    $this->inventory = tempnam(sys_get_temp_dir(), 'oauth-inventory');
    file_put_contents($this->inventory, '[{"type":"package","id":"one","label":"First"},{"type":"package","id":"two","label":"Second"}]');
    config(['infrastructure.auth_identity_uuid' => $server->getKey(), 'infrastructure.auth_shard_identifier' => $server->ShardIdentifier,
        'developer.grant_resources_file' => $this->inventory]);
    $this->portal = consentApp(PortalAccountAccess::AUDIENCE, ['portal.network.read']);
    $this->portalFile = tempnam(sys_get_temp_dir(), 'oauth-consent');
    file_put_contents($this->portalFile, $this->portal->getKey());
    $this->priorPortal = getenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE');
    putenv('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$this->portalFile);
    $this->owner = consentIdentity();
    $this->role = Role::query()->create(['RoleIdentifier' => NetworkApplicationOwnership::ROLE]);
    $this->owner->roles()->attach($this->role, ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
    $this->read = OAuthGrantCatalog::find('package', 'read');
    $this->delete = OAuthGrantCatalog::find('package', 'delete');
    $this->personal = OAuthGrantCatalog::find('account', 'read');
    $pairs = [$this->read, $this->delete, $this->personal];
    foreach ($pairs as $row) {
        Scope::query()->create(['ScopeIdentifier' => $row['scope'], 'ScopeShard' => $server->ShardIdentifier]);
        Permission::query()->create(['PermissionIdentifier' => $row['permission'], 'PermissionScope' => $row['scope']]);
        $this->role->scopes()->attach($row['scope'], ['RoleScopeReferenceIdentifier' => (string) Str::ulid()]);
        $this->role->permissions()->attach($row['permission'], ['RolePermissionReferenceIdentifier' => (string) Str::ulid()]);
    }
    $this->appClient = consentApp(OAuthGrantCatalog::AUDIENCE, array_column($pairs, 'scope'));
    $this->body = ['client_id' => $this->appClient->getKey(), 'zone' => 'network', 'scopes' => [$this->read['scope']],
        'permissions' => [$this->read['permission']], 'resources' => [['type' => 'package', 'id' => 'one']]];
    $this->base = '/api/v1/oauth/grants';
    $this->token = consentBearer();
});

afterEach(function (): void {
    if (isset($this->portalFile)) {
        putenv($this->priorPortal === false ? 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE' : 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE='.$this->priorPortal);
        unlink($this->portalFile);
        unlink($this->inventory);
    }
});

test('only a new matching account login can approve once and only the selected app can exercise the exact grant', function (): void {
    $this->getJson($this->base.'/catalog')->assertUnauthorized();
    $this->withToken($this->token)->getJson($this->base.'/catalog')->assertOk()->assertJsonPath('zone', 'network')
        ->assertJsonPath('clients.0.id', $this->appClient->getKey())->assertJsonCount(2, 'resources')
        ->assertJsonCount(2, 'clients.0.scopes')->assertDontSee('never-return-this');
    $id = $this->postJson($this->base.'/request', $this->body)->assertCreated()
        ->assertJsonFragment($this->body + ['client_name' => $this->appClient->ClientName, 'audience' => 'nova.grants'])->json('request_id');
    $decision = ['request_id' => $id, 'decision' => 'approve'];
    $this->postJson($this->base.'/decision', $decision)->assertForbidden();
    $this->withToken(consentBearer((string) Str::uuid()))->postJson($this->base.'/decision', $decision)->assertUnauthorized();
    $other = consentIdentity();
    $this->withToken(consentBearer($id, $other))->postJson($this->base.'/decision', $decision)->assertNotFound();
    $proof = consentBearer($id);
    $this->withToken($proof)->getJson($this->base.'/list')->assertUnauthorized();
    $grant = $this->postJson($this->base.'/decision', $decision)->assertOk()->assertJsonPath('status', 'approved')->json('grant_id');
    $this->postJson($this->base.'/decision', $decision)->assertConflict();
    $this->withToken($this->token)->getJson($this->base.'/list')->assertOk()->assertJsonPath('data.0.id', $grant);
    $this->withToken(consentBearer(null, $other))->getJson($this->base.'/list')->assertExactJson(['data' => []]);
    $this->deleteJson($this->base.'/'.$grant)->assertNotFound();
    $app = consentClientBearer();
    $this->withToken($app)->getJson($this->base.'/list')->assertForbidden();
    $check = fn ($bearer, $zone = 'network', $id = 'one', $action = 'read') => app(OAuthGrantAccess::class)
        ->allows($bearer, $grant, $this->owner->getKey(), $zone, 'package', $id, $action);
    expect($check($app))->toBeTrue()
        ->and($check($app, id: 'two'))->toBeFalse()
        ->and($check($app, action: 'delete'))->toBeFalse()
        ->and($check($app, 'personal'))->toBeFalse()
        ->and($check($this->token))->toBeFalse()
        ->and($check(consentClientBearer(scopes: [$this->delete['scope']])))->toBeFalse()
        ->and($check(consentClientBearer(consentApp('nova.grants', [$this->read['scope']]))))->toBeFalse();
    $this->withToken($this->token)->deleteJson($this->base.'/'.$grant)->assertOk()->assertExactJson(['status' => 'revoked']);
    expect($check($app))->toBeFalse();
});

test('rejects mixed pairs, duplicate and unapproved resources, unauthorized zones and grant injection', function (): void {
    $this->withToken($this->token);
    foreach ([
        ['zone' => 'organization'], ['permissions' => [$this->delete['permission']]],
        ['resources' => array_merge($this->body['resources'], $this->body['resources'])],
        ['resources' => [['type' => 'package', 'id' => '*']]], ['audience' => 'nova.grants'],
    ] as $override) {
        $this->postJson($this->base.'/request', $override + $this->body)->assertUnprocessable();
    }
    foreach ([
        ['zone' => 'personal'], ['client_id' => $this->portal->getKey()],
        ['resources' => [['type' => 'package', 'id' => 'unknown']]],
    ] as $override) {
        $this->postJson($this->base.'/request', $override + $this->body)->assertForbidden();
    }
    file_put_contents($this->inventory, '[{"type":"package","id":"one","label":"Name"},{"type":"invalid"}]');
    $this->postJson($this->base.'/request', $this->body)->assertForbidden();
    $this->getJson($this->base.'/catalog?zone=personal')->assertOk()->assertJsonPath('resources.0.id', $this->owner->getKey());
});

test('denial, expiry and changed client configuration invalidate requests', function (): void {
    $request = fn () => $this->withToken($this->token)->postJson($this->base.'/request', $this->body)->assertCreated()->json('request_id');
    $approve = fn ($id) => $this->withToken(consentBearer($id))->postJson($this->base.'/decision', ['request_id' => $id, 'decision' => 'approve']);
    $id = $request();
    $this->postJson($this->base.'/decision', ['request_id' => $id, 'decision' => 'deny'])->assertExactJson(['status' => 'denied']);
    $approve($id)->assertConflict();
    $id = $request();
    $this->appClient->update(['ClientName' => 'Different name']);
    $approve($id)->assertConflict();
    $id = $request();
    $this->travel(301)->seconds();
    $approve($id)->assertConflict();
});

test('personal consent follows the account ID and rechecks scope and permission assignments at use', function (): void {
    $body = ['zone' => 'personal', 'scopes' => [$this->personal['scope']], 'permissions' => [$this->personal['permission']],
        'resources' => [['type' => 'account', 'id' => $this->owner->getKey()]]] + $this->body;
    $this->withToken($this->token)->postJson($this->base.'/request', ['resources' => [['type' => 'account', 'id' => (string) Str::uuid()]]] + $body)->assertForbidden();
    $id = $this->postJson($this->base.'/request', $body)->assertCreated()->json('request_id');
    $grant = $this->withToken(consentBearer($id))->postJson($this->base.'/decision', ['request_id' => $id, 'decision' => 'approve'])->assertOk()->json('grant_id');
    $app = consentClientBearer();
    $check = fn () => app(OAuthGrantAccess::class)->allows($app, $grant, $this->owner->getKey(), 'personal', 'account', $this->owner->getKey(), 'read');
    expect($check())->toBeTrue();
    Permission::query()->whereKey($this->personal['permission'])->update(['bIsActive' => false]);
    expect($check())->toBeFalse();
    Permission::query()->whereKey($this->personal['permission'])->update(['bIsActive' => true]);
    $this->role->scopes()->detach($this->personal['scope']);
    expect($check())->toBeFalse();
    $this->withToken($this->token)->deleteJson($this->base.'/'.$grant)->assertOk();
});
