<?php

use App\Models\Authentication\Server;
use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RolePermissionReference;
use App\Models\Authorisation\RoleScopeReference;
use App\Models\Authorisation\Scope;
use App\Services\OAuthGrantCatalog;
use Database\Seeders\ScopeSeeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

function oauthGrantCatalogServer(): Server
{
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'RestrictionsConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('AuthConnection', function (): void {
        (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();
    });
    foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_*.php')) as $file) {
        (require $file)->up();
    }

    $server = Server::factory()->create(['ShardIdentifier' => 'infra.auth-api', 'ShardPublicKey' => 'unused test key']);
    config([
        'infrastructure.auth_identity_uuid' => $server->getKey(),
        'infrastructure.auth_shard_identifier' => $server->ShardIdentifier,
    ]);

    return $server;
}

test('the delegated catalog has unambiguous bounded operations and explicit zone membership', function (): void {
    $document = OAuthGrantCatalog::document();
    $access = $document['access'];
    $zones = array_column($document['zones'], 'id');

    expect(OAuthGrantCatalog::AUDIENCE)->toBe('nova.grants')
        ->and($zones)->toBe(['personal', 'network'])
        ->and($access)->toBe(OAuthGrantCatalog::access())
        ->and(count($access))->toBeLessThanOrEqual(128)
        ->and(array_unique(array_column($access, 'scope')))->toHaveCount(count($access))
        ->and(array_unique(array_column($access, 'permission')))->toHaveCount(count($access));

    foreach ($access as $row) {
        $suffix = $row['type'].'.'.$row['action'];
        expect($row['type'])->toMatch('/\A[a-z][a-z-]{0,31}\z/')
            ->and($row['action'])->toMatch('/\A[a-z][a-z-]{0,31}\z/')
            ->and($row['scope'])->toBe('com.epicnova.oauth.'.$suffix)
            ->and($row['permission'])->toBe('com.epicnova.permissions.oauth.'.$suffix)
            ->and($row['label'])->not->toBeEmpty()
            ->and(strlen($row['label']))->toBeLessThanOrEqual(120)
            ->and($row['zones'])->not->toBeEmpty()
            ->and(array_diff($row['zones'], $zones))->toBe([])
            ->and(OAuthGrantCatalog::find($row['type'], $row['action']))->toBe($row);
    }

    expect(OAuthGrantCatalog::find('identity', 'email')['zones'])->toBe(['personal'])
        ->and(OAuthGrantCatalog::find('profile', 'read')['zones'])->toBe(['personal'])
        ->and(OAuthGrantCatalog::find('vpn', 'issue')['zones'])->toBe(['personal', 'network'])
        ->and(OAuthGrantCatalog::find('network', 'assign-role')['zones'])->toBe(['network'])
        ->and(OAuthGrantCatalog::find('package', 'read')['zones'])->toBe(['network'])
        ->and(OAuthGrantCatalog::find('package', '*'))->toBeNull()
        ->and(OAuthGrantCatalog::find('profile', 'READ'))->toBeNull()
        ->and(OAuthGrantCatalog::find('organization', 'read'))->toBeNull();
});

test('the existing permissions sync seeds both sides of each grant without assigning rights or undoing policy', function (): void {
    $server = oauthGrantCatalogServer();
    $this->artisan('auth:permissions --sync')->assertSuccessful();

    $access = OAuthGrantCatalog::access();
    $scopes = Scope::query()->whereKey(array_column($access, 'scope'))->get()->keyBy('ScopeIdentifier');
    $permissions = Permission::query()->whereKey(array_column($access, 'permission'))->get()->keyBy('PermissionIdentifier');
    expect($scopes)->toHaveCount(count($access))
        ->and($permissions)->toHaveCount(count($access))
        ->and(RolePermissionReference::query()->count())->toBe(0)
        ->and(RoleScopeReference::query()->count())->toBe(0)
        ->and(AuthenticatablePermissionReference::query()->count())->toBe(0)
        ->and(AuthenticatableRoleReference::query()->count())->toBe(0);
    foreach ($access as $row) {
        $scope = $scopes->get($row['scope']);
        $permission = $permissions->get($row['permission']);
        expect($scope->ScopeDescription)->toBe($row['label'])
            ->and($scope->ScopeShard)->toBe($server->ShardIdentifier)
            ->and($scope->bIsActive)->toBeTrue()
            ->and($permission->PermissionScope)->toBe($scope->getKey())
            ->and($permission->PermissionDescription)->toBe($row['label'])
            ->and($permission->bIsActive)->toBeTrue();
    }

    $scope = $scopes->first();
    $permission = $permissions->first();
    $scope->update(['bIsActive' => false, 'ScopeDescription' => 'Paused by operator']);
    $permission->update(['bIsActive' => false, 'PermissionDescription' => 'Disabled by operator']);
    $role = Role::query()->create(['RoleIdentifier' => 'fixture-reviewer']);
    $role->permissions()->attach($permission->getKey(), ['RolePermissionReferenceIdentifier' => (string) Str::ulid()]);
    $this->artisan('auth:permissions --sync')->assertSuccessful();

    expect($scope->refresh()->bIsActive)->toBeFalse()
        ->and($scope->ScopeDescription)->toBe('Paused by operator')
        ->and($permission->refresh()->bIsActive)->toBeFalse()
        ->and($permission->PermissionDescription)->toBe('Disabled by operator')
        ->and(RolePermissionReference::query()->sole()->RoleIdentifier)->toBe($role->getKey())
        ->and(RoleScopeReference::query()->count())->toBe(0);
});

test('the catalog waits for a verified local shard and rejects conflicting identifiers without partial inserts', function (): void {
    $server = oauthGrantCatalogServer();
    config(['infrastructure.auth_identity_uuid' => null]);
    $this->seed(ScopeSeeder::class);
    expect(Scope::query()->count())->toBe(0)
        ->and(Permission::query()->count())->toBe(0);

    config(['infrastructure.auth_identity_uuid' => $server->getKey()]);
    $grant = OAuthGrantCatalog::find('backup', 'restore');
    $existing = Permission::query()->create(['PermissionIdentifier' => $grant['permission']]);
    expect(fn () => $this->seed(ScopeSeeder::class))->toThrow(DomainException::class, $grant['permission'])
        ->and($existing->refresh()->PermissionScope)->toBeNull()
        ->and(Scope::query()->whereKey(array_column(OAuthGrantCatalog::access(), 'scope'))->count())->toBe(0)
        ->and(Permission::query()->count())->toBe(1);

    $existing->delete();
    $other = Server::factory()->create(['ShardPublicKey' => 'unrelated test key']);
    $existingScope = Scope::query()->create(['ScopeIdentifier' => $grant['scope'], 'ScopeShard' => $other->ShardIdentifier]);
    expect(fn () => $this->seed(ScopeSeeder::class))->toThrow(DomainException::class, $grant['scope'])
        ->and($existingScope->refresh()->ScopeShard)->toBe($other->ShardIdentifier)
        ->and(Permission::query()->count())->toBe(0);
});

test('the published operator list contains every grant pair once under the supported zones', function (): void {
    $text = file_get_contents(base_path('docs/OAUTH-GRANTS.md'));
    $documented = [];
    $zones = [];
    foreach (explode("\n", $text) as $line) {
        if (str_starts_with($line, '### ')) {
            preg_match_all('/`([a-z-]+)`/', $line, $matches);
            $zones = $matches[1];
        }
        if (preg_match('/^\| [^|]+ \| `([^`]+)` \| `([^`]+)` \|$/', $line, $matches)) {
            $documented[] = [$matches[1], $matches[2], $zones];
        }
    }

    $expected = array_map(fn (array $row): array => [$row['scope'], $row['permission'], $row['zones']], OAuthGrantCatalog::access());
    expect($documented)->toBe($expected)
        ->and($text)->toContain(count($expected).' einzeln freigebbare Aktionen');
});
