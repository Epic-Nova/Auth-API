<?php

use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\BearerTokenService;
use Illuminate\Support\Facades\DB;

beforeEach(function () {
    config([
        'database.default' => 'RestrictionsConnection',
        'database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:'],
        'infrastructure.auth_identity_uuid' => null,
        'database.connections.RestrictionsConnection' => [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'foreign_key_constraints' => true,
        ],
    ]);
    DB::purge('RestrictionsConnection');

    foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_*.php')) as $file) {
        (require $file)->up();
    }

    $bearer = $this->mock(BearerTokenService::class);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with(null)->andThrow(new RuntimeException('Bearer token missing.'));
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('account')->andReturn(['Roles' => []]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn(['Roles' => ['com.epicnova.roles.admin']]);
});

test('authorisation writes require a verified admin role and the declared HTTP method', function () {
    $role = ['role_identifier' => 'com.epicnova.roles.test'];
    $this->postJson('/api/v1/authorisation', $role)->assertUnauthorized();
    $this->withToken('account')->postJson('/api/v1/authorisation/create', $role)->assertForbidden();
    $this->withToken('admin')->postJson('/api/v1/authorisation/update', $role)->assertMethodNotAllowed();

    expect(Role::query()->count())->toBe(0);
});

test('roles use canonical identifiers and ancestry cannot introduce a cycle', function () {
    $parent = 'com.epicnova.roles.parent';
    $child = 'com.epicnova.roles.child';
    $this->withToken('admin')->postJson('/api/v1/authorisation', ['role_identifier' => $parent])->assertCreated();
    $this->postJson('/api/v1/authorisation/create', [
        'role_identifier' => $child,
        'parent_role_identifier' => $parent,
    ])->assertCreated()->assertJsonPath('role.ParentRoleIdentifier', $parent);

    $this->getJson('/api/v1/authorisation/'.$child)->assertOk()->assertJsonPath('role.RoleIdentifier', $child);
    $this->getJson('/api/v1/authorisation')->assertOk()->assertJsonPath('roles.0.RoleIdentifier', $child);
    $this->patchJson('/api/v1/authorisation/'.$parent, ['parent_role_identifier' => $child])
        ->assertUnprocessable()->assertJsonValidationErrors('parent_role_identifier');
    $this->putJson('/api/v1/authorisation/update', [
        'role_identifier' => $child,
        'parent_role_identifier' => null,
    ])->assertOk()->assertJsonPath('role.ParentRoleIdentifier', null);
    $this->deleteJson('/api/v1/authorisation/'.$child)->assertOk();

    expect(Role::query()->find($child))->toBeNull();
});

test('scopes require a real shard and retain their identifier when updated', function () {
    $shard = Shard::query()->create([
        'ShardIdentifier' => 'com.epicnova.shards.test',
        'ShardPublicKey' => 'unused in this test',
    ]);
    $data = ['scope_identifier' => 'com.epicnova.scopes.test', 'is_active' => true];
    $this->withToken('admin')->postJson('/api/v1/authorisation/create-scope', $data)
        ->assertUnprocessable()->assertJsonValidationErrors('scope_shard');
    $this->postJson('/api/v1/authorisation/create-scope', $data + ['scope_shard' => 'missing'])
        ->assertUnprocessable()->assertJsonValidationErrors('scope_shard');
    $this->postJson('/api/v1/authorisation/create-scope', $data + ['scope_shard' => $shard->getKey()])
        ->assertCreated()->assertJsonPath('scope.ScopeShard', $shard->getKey());
    $this->putJson('/api/v1/authorisation/update-scope', [
        'scope_identifier' => $data['scope_identifier'],
        'is_active' => false,
    ])->assertOk()->assertJsonPath('scope.bIsActive', false);
    $this->getJson('/api/v1/authorisation/list-scope')->assertOk()->assertJsonPath('scopes.0.ScopeIdentifier', $data['scope_identifier']);
    $this->deleteJson('/api/v1/authorisation/delete-scope', ['scope_identifier' => $data['scope_identifier']])->assertOk();

    expect(Scope::query()->count())->toBe(0);
});

test('permissions retain their validated scope and parent metadata', function () {
    $shard = Shard::query()->create([
        'ShardIdentifier' => 'com.epicnova.shards.test',
        'ShardPublicKey' => 'unused in this test',
    ]);
    $scope = Scope::query()->create([
        'ScopeIdentifier' => 'com.epicnova.scopes.test',
        'ScopeShard' => $shard->getKey(),
    ]);
    $parent = 'com.epicnova.permissions.parent';
    $child = 'com.epicnova.permissions.child';

    $this->withToken('admin')->postJson('/api/v1/authorisation/create-permission', [
        'permission_identifier' => $parent,
        'is_active' => true,
    ])->assertCreated();
    $this->postJson('/api/v1/authorisation/create-permission', [
        'permission_identifier' => $child,
        'permission_scope' => $scope->getKey(),
        'parent_permission' => $parent,
        'is_active' => true,
    ])->assertCreated()->assertJsonPath('permission.PermissionScope', $scope->getKey())
        ->assertJsonPath('permission.ParentPermission', $parent);

    $this->patchJson('/api/v1/authorisation/update-permission', [
        'permission_identifier' => $parent,
        'parent_permission' => $child,
    ])->assertUnprocessable()->assertJsonValidationErrors('parent_permission');
    $this->putJson('/api/v1/authorisation/update-permission', [
        'permission_identifier' => $child,
        'permission_scope' => null,
    ])->assertOk()->assertJsonPath('permission.PermissionScope', null);
    $this->getJson('/api/v1/authorisation/list-permission')->assertOk()->assertJsonPath('permissions.0.PermissionIdentifier', $child);
    $this->deleteJson('/api/v1/authorisation/delete-permission', ['permission_identifier' => $child])->assertOk();

    expect(Permission::query()->find($child))->toBeNull();
});

test('reads and updates a role’s direct relationships with existing administrative access', function () {
    $role = Role::query()->create(['RoleIdentifier' => 'test.relationships']);
    $permission = Permission::query()->create(['PermissionIdentifier' => 'test.use', 'bIsActive' => true]);
    $shard = Shard::query()->create(['ShardIdentifier' => 'test.shard', 'ShardPublicKey' => 'fixture']);
    $path = '/api/v1/authorisation/'.$role->getKey();

    $this->withToken('account')->patchJson($path, ['permission_identifiers' => [$permission->getKey()]])->assertForbidden();
    $this->withToken('admin')->patchJson($path, [
        'permission_identifiers' => [$permission->getKey()],
        'shard_identifiers' => [$shard->getKey()],
    ])->assertOk()->assertJsonPath('role.permission_identifiers', ['test.use']);
    $this->patchJson($path, ['permission_identifiers' => ['missing'], 'shard_identifiers' => []])
        ->assertUnprocessable()->assertJsonValidationErrors('permission_identifiers');
    $this->getJson($path)->assertOk()->assertJsonPath('role.permission_identifiers', ['test.use'])
        ->assertJsonPath('role.shard_identifiers', ['test.shard']);
    $this->patchJson($path, ['permission_identifiers' => []])->assertOk()
        ->assertJsonPath('role.permission_identifiers', [])->assertJsonPath('role.shard_identifiers', ['test.shard']);
});

test('editor pages are ordered and searchable across the complete access catalogue', function () {
    foreach (['deploy_rw', 'deploy_r', 'deployXrw', 'deploy_w'] as $name) {
        Permission::query()->create(['PermissionIdentifier' => $name, 'bIsActive' => true]);
        Role::query()->create(['RoleIdentifier' => $name]);
    }
    foreach (['list-permission' => 'permissions', 'list' => 'roles'] as $suffix => $key) {
        $url = '/api/v1/authorisation/'.$suffix;
        $column = $key === 'roles' ? 'RoleIdentifier' : 'PermissionIdentifier';
        $this->getJson($url)->assertOk()->assertJsonCount(4, $key)->assertJsonMissingPath('pagination');
        $this->getJson($url.'?page=2&per_page=1&search=DEPLOY_')->assertOk()
            ->assertJsonPath('pagination.total', 3)->assertJsonPath('pagination.page', 2)
            ->assertJsonPath('pagination.per_page', 1)->assertJsonCount(1, $key)
            ->assertJsonPath($key.'.0.'.$column, 'deploy_rw');
        $this->getJson($url.'?search=%25')->assertOk()->assertJsonPath('pagination.total', 0);
        $this->getJson($url.'?page=0')->assertUnprocessable();
        $this->getJson($url.'?per_page=51')->assertUnprocessable();
    }
    $this->getJson('/api/v1/authorisation/list-scope?page=1')->assertOk()->assertJsonPath('pagination.total', 0);
});
