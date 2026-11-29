<?php

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

beforeEach(function () {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');

    (require database_path('migrations/AuthConnection/2026_05_18_230606_create_authenticatable_table.php'))->up();
    DB::setDefaultConnection('RestrictionsConnection');
    foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*_table.php')) as $migration) {
        (require $migration)->up();
    }
    DB::setDefaultConnection('AuthConnection');

    $this->policyFile = tempnam(sys_get_temp_dir(), 'infrastructure-policy-');
    $application = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Application',
    ]);
    $this->shard = Shard::query()->forceCreate([
        'ShardIdentifier' => 'infra.policy-test',
        'ShardPublicKey' => 'test public key',
        'ServerAuthenticatableIdentifier' => $application->getKey(),
        'InfrastructureBootstrap' => ['service' => 'auth-api', 'channel' => 'development'],
    ]);
});

afterEach(function () {
    unlink($this->policyFile);
});

test('workload policy updates only the bound Shard access field and accepts an empty policy', function () {
    $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
        ->assertExitCode(2);

    file_put_contents($this->policyFile, '{"gateway":["config.read"],"kvs":{"read":["app."],"write":["app.state."]}}');
    $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
        ->assertSuccessful();
    expect($this->shard->refresh()->InfrastructureBootstrap)->toBe([
        'service' => 'auth-api',
        'channel' => 'development',
        'access' => ['gateway' => ['config.read'], 'kvs' => ['read' => ['app.'], 'write' => ['app.state.']]],
    ])->and(Scope::query()->count())->toBe(0)
        ->and(AuthenticatableRoleReference::query()->count())->toBe(0);

    file_put_contents($this->policyFile, '{}');
    $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
        ->assertSuccessful();
    expect($this->shard->refresh()->InfrastructureBootstrap)->toBe([
        'service' => 'auth-api',
        'channel' => 'development',
        'access' => ['gateway' => [], 'kvs' => ['read' => [], 'write' => []]],
    ]);
});

test('invalid policy documents leave the Shard access unchanged', function () {
    foreach ([
        '[]',
        '{"other":true}',
        '{"gateway":null}',
        '{"gateway":{}}',
        '{"gateway":["gateway.config.write"]}',
        '{"kvs":[]}',
        '{"kvs":{"read":null}}',
        '{"kvs":{"read":["app.*"]}}',
        '{"kvs":{"write":[true]}}',
        '{"kvs":{"delete":["app."]}}',
        '{"storage":{"objects.read":["*"]}}',
        '{"storage":{"objects.delete":[]}}',
        '{"storage":{"objects.read":{"owner":"0208ffff-bcfe-4ccd-97e6-d98914ea5cee"}}}',
    ] as $document) {
        file_put_contents($this->policyFile, $document);
        $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
            ->assertExitCode(2);
    }

    expect($this->shard->refresh()->InfrastructureBootstrap)->toBe(['service' => 'auth-api', 'channel' => 'development']);
});

test('stores Storage Account allowlists per capability without granting token scopes', function () {
    $id = (string) Str::uuid();
    file_put_contents($this->policyFile, json_encode(['storage' => ['objects.read' => [$id, $id], 'spds.grant' => [$id]]], JSON_THROW_ON_ERROR));
    $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
        ->assertSuccessful();
    expect($this->shard->refresh()->InfrastructureBootstrap['access']['storage'])->toBe(['objects.read' => [$id], 'spds.grant' => [$id]])
        ->and(Scope::query()->count())->toBe(0);
});

test('a claim to another Shard or an unbound profile does not receive access policy', function () {
    file_put_contents($this->policyFile, '{"gateway":["config.write"]}');
    $this->artisan('nova:set-shard-workload-policy', ['shard' => 'infra.POLICY-test', 'policy-file' => $this->policyFile])
        ->assertExitCode(1);
    $this->shard->forceFill(['ServerAuthenticatableIdentifier' => null])->save();
    $this->artisan('nova:set-shard-workload-policy', ['shard' => $this->shard->getKey(), 'policy-file' => $this->policyFile])
        ->assertExitCode(1);

    expect($this->shard->refresh()->InfrastructureBootstrap)->toBe(['service' => 'auth-api', 'channel' => 'development']);
});
