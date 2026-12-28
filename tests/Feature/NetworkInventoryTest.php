<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Role;
use App\Services\BearerTokenService;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

beforeEach(function () {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    foreach ([
        'AuthConnection' => [
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_07_23_000001_create_oauth_clients_table.php',
            '2026_07_23_000003_add_application_identity_to_oauth_clients_table.php',
            '2026_07_23_000005_add_application_owner_to_authenticatable.php',
        ],
        'RestrictionsConnection' => [
            '2026_05_18_230642_create_roles_table.php',
            '2026_05_18_230643_create_shards_table.php',
            '2026_05_18_230653_create_authenticatable_role_references_table.php',
            '2026_05_18_230657_create_banned_authenticatable_table.php',
            '2026_05_18_230658_create_banned_authenticatable_banned_in_table.php',
            '2026_11_29_000003_add_network_delivery_to_shards.php',
        ],
    ] as $connection => $files) {
        DB::purge($connection);
        DB::usingConnection($connection, function () use ($connection, $files): void {
            foreach ($files as $file) {
                (require database_path('migrations/'.$connection.'/'.$file))->up();
            }
        });
    }
    Role::query()->create(['RoleIdentifier' => NetworkApplicationOwnership::ROLE]);
    (require database_path('migrations/AuthConnection/2026_12_28_124437_create_network_inventory_revisions.php'))->up();
    Role::query()->create(['RoleIdentifier' => NetworkApplicationOwnership::PLATFORM_ADMIN]);
    $this->identity = Authenticatable::query()->create(['AuthenticatableIdentifier' => fake()->uuid(), 'AuthenticatableType' => 'Account']);
    $this->identity->roles()->attach(NetworkApplicationOwnership::PLATFORM_ADMIN, ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
    $account = Account::query()->create(['AccountIdentifier' => $this->identity->getKey(), 'Region' => 'Europe']);
    $this->server = Server::factory()->create(['bIsActive' => true]);
    $payload = ['jti' => fake()->uuid(), 'sub' => ['authenticatable_id:'.$account->getKey(), 'account_id:'.$account->getKey()],
        'Roles' => [NetworkApplicationOwnership::PLATFORM_ADMIN]];
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('admin')->andReturn($payload);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('workload')->andReturn($payload + ['token_use' => IssuedToken::WORKLOAD_USE]);
    $this->base = '/api/v1/network-admin/inventory';
    $this->withToken('admin');
    $this->plan = ['expected_revision' => 0, 'inventory' => [
        'sites' => ['frankfurt'],
        'networks' => [['id' => 'lab', 'vrf' => 'private', 'site' => 'frankfurt', 'vlan' => 12, 'prefix' => '10.12.0.0/24']],
        'hosts' => [['id' => 'workstation', 'role' => 'developer', 'site' => 'frankfurt']],
        'interfaces' => [['id' => 'eth0', 'host_id' => 'workstation', 'network' => 'lab', 'ip' => '10.12.0.4']],
        'services' => [['service' => 'auth-api', 'id' => 'auth-1', 'interface' => 'eth0', 'environment' => 'development',
            'deployment' => 'testing', 'application_id' => $this->server->getKey(), 'tcp' => [443], 'udp' => [], 'local' => true]],
    ]];
});

test('inventory exports canonical names and keeps revision history private', function () {
    $this->getJson($this->base)->assertOk()->assertJsonPath('revision', 0);
    $this->postJson($this->base, $this->plan)->assertCreated()
        ->assertJsonPath('export.instances.0.hostname', 'auth-api.sakuras-playtime.workstation.satorus-laboratory.epicnova.net')
        ->assertJsonPath('export.local_commands.0.command_host_id', 'cmd-workstation')
        ->assertJsonMissingPath('export.instances.0.ip');
    $this->postJson($this->base, $this->plan)->assertConflict();
    $change = $this->plan;
    $change['expected_revision'] = 1;
    $change['inventory']['interfaces'][0]['ip'] = '10.12.0.5';
    $this->postJson($this->base, $change)->assertCreated()->assertJsonPath('revision', 2);
    $this->getJson($this->base.'/1')->assertOk()->assertJsonPath('inventory.interfaces.0.ip', '10.12.0.4');
    $this->getJson($this->base.'/3')->assertNotFound();
    $this->withToken('workload')->getJson($this->base)->assertForbidden();
    $this->identity->roles()->detach();
    $this->withToken('admin')->getJson($this->base)->assertForbidden();
    $this->postJson($this->base, $change)->assertForbidden();
});

test('rejects invalid network allocations and inactive servers without a revision', function () {
    foreach (['networks.0.prefix' => '10.12.0.1/24', 'interfaces.0.ip' => '10.20.1.1', 'hosts.0.site' => 'elsewhere',
        'services.0.deployment' => 'release', 'services.0.tcp' => [443, 443], 'services.0.command_host' => 'malicious.example',
        'services.0.service' => 'malformed.name', 'networks.0.vlan' => 4095, 'networks.0' => null, 'services.0' => [], 'services.0.tcp' => null, 'hosts.0' => 'host'] as $path => $value) {
        $change = $this->plan;
        data_set($change, 'inventory.'.$path, $value);
        $this->postJson($this->base, $change)->assertUnprocessable();
    }
    $change = $this->plan;
    $change['inventory']['networks'][] = ['id' => 'lab2', 'vrf' => 'private', 'site' => 'frankfurt', 'vlan' => 13, 'prefix' => '10.12.0.0/26'];
    $this->postJson($this->base, $change)->assertUnprocessable();
    $this->server->forceFill(['InfrastructureBootstrap' => ['service' => 'another-service']])->save();
    $this->postJson($this->base, $this->plan)->assertUnprocessable()->assertJsonValidationErrors('inventory.services.0.service');
    $this->server->forceFill(['bIsActive' => false])->save();
    $this->postJson($this->base, $this->plan)->assertUnprocessable();
    $this->getJson($this->base)->assertJsonPath('revision', 0);
});

test('distinct VRFs can reuse IPv6 ranges but an address is unique within one VRF', function () {
    $change = $this->plan;
    $change['inventory']['networks'][0]['prefix'] = 'fd00::/64';
    $change['inventory']['networks'][] = ['id' => 'lab2', 'vrf' => 'green', 'site' => 'frankfurt', 'vlan' => 15, 'prefix' => 'fd00::/64'];
    $change['inventory']['interfaces'][0]['ip'] = 'fd00::1';
    $change['inventory']['interfaces'][] = ['id' => 'eth1', 'host_id' => 'workstation', 'network' => 'lab', 'ip' => 'fd00:0::1'];
    $this->postJson($this->base, $change)->assertUnprocessable();
    $change['inventory']['interfaces'][1]['network'] = 'lab2';
    $this->postJson($this->base, $change)->assertCreated();
});
