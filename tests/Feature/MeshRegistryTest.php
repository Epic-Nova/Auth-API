<?php

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Services\BearerTokenService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'celestia.mesh.heartbeat_ttl_seconds' => 45,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_07_23_000001_create_oauth_clients_table.php',
            '2026_07_23_000003_add_application_identity_to_oauth_clients_table.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });
    DB::usingConnection('RestrictionsConnection', function (): void {
        (require database_path('migrations/RestrictionsConnection/2026_05_18_230643_create_shards_table.php'))->up();
    });
});

test('a mesh application publishes its active shard instance and the lease expires', function (): void {
    $clientId = (string) Str::uuid();
    $instance = 'search-node-01';
    $endpoint = 'https://search-node-01.example.com:8090';
    $scope = 'mesh.registry.write';
    $server = Server::factory()->create([
        'ShardPublicKey' => 'fixture public key',
        'InfrastructureBootstrap' => ['mesh_registry' => [$instance => ['endpoint' => $endpoint, 'capabilities' => ['search.query']]]],
    ]);
    $client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => $clientId, 'ClientName' => 'Mesh test writer', 'ClientSecretHash' => 'fixture',
        'AllowedAudiences' => ['celestianova'], 'AllowedScopes' => [$scope], 'IsActive' => true,
        'ApplicationIdentity' => $server->getKey(),
    ]);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('mesh-writer')->andReturn([
        'client_id' => $clientId, 'sub' => ['client_id:'.$clientId], 'grant_type' => 'client_credentials',
        'aud' => ['celestianova'], 'Scopes' => [$scope],
    ]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('mesh-reader')->andReturn([
        'Scopes' => ['mesh.registry.read'], 'Permissions' => ['mesh.registry.read'],
    ]);

    $base = '/api/v1/celestia-instances';
    $heartbeat = ['instance_id' => $instance, 'mesh_endpoint' => $endpoint, 'capabilities' => ['search.query'], 'health' => 'healthy'];
    $this->withToken('mesh-writer')->postJson($base.'/heartbeat', $heartbeat)->assertOk();
    $this->postJson($base.'/heartbeat', [...$heartbeat, 'instance_id' => 'other-node'])->assertForbidden();
    $this->postJson($base.'/heartbeat', [...$heartbeat, 'mesh_endpoint' => 'https://other-node.example.com:8090'])->assertForbidden();
    $this->postJson($base.'/heartbeat', [...$heartbeat, 'capabilities' => ['other.service']])->assertForbidden();

    $client->forceFill(['IsActive' => false])->save();
    $this->postJson($base.'/heartbeat', $heartbeat)->assertForbidden();
    $this->withToken('mesh-reader')->getJson($base.'/election')->assertOk()->assertJsonPath('instances.0.instance_id', $instance);
    $this->travel(46)->seconds();
    $this->getJson($base.'/election')->assertOk()->assertJsonCount(0, 'instances');
});

test('the dedicated provider writer only registers the configured identity and endpoint', function (): void {
    $clientId = (string) Str::uuid();
    $instance = 'provider-host-01';
    $endpoint = 'http://provider-host:8094';
    $scope = 'mesh.registry.write';
    $setting = 'INFRA_PROVIDER_MESH_WRITER_ID_FILE';
    $previousSetting = getenv($setting);
    $credential = tempnam(sys_get_temp_dir(), 'provider-mesh-writer');
    file_put_contents($credential, $clientId);
    putenv($setting.'='.$credential);

    try {
        config(['celestia.mesh.provider_host_instance_id' => $instance, 'celestia.mesh.provider_host_endpoint' => $endpoint]);
        Authenticatable::query()->create(['AuthenticatableIdentifier' => $clientId, 'AuthenticatableType' => 'Application']);
        OAuthClient::query()->create([
            'OAuthClientIdentifier' => $clientId, 'ClientName' => 'Fixture provider writer', 'ClientSecretHash' => 'fixture',
            'AllowedAudiences' => ['celestianova'], 'AllowedScopes' => [$scope], 'IsActive' => true,
        ]);
        $this->mock(BearerTokenService::class)
            ->shouldReceive('resolvePayloadFromBearer')->with('provider-writer')->andReturn([
                'client_id' => $clientId, 'sub' => ['client_id:'.$clientId], 'grant_type' => 'client_credentials',
                'aud' => ['celestianova'], 'Scopes' => [$scope],
            ]);

        $path = '/api/v1/celestia-instances/heartbeat';
        $heartbeat = ['instance_id' => $instance, 'mesh_endpoint' => $endpoint, 'capabilities' => ['authproviders.php84'], 'health' => 'healthy'];
        $this->withToken('provider-writer')->postJson($path, $heartbeat)->assertOk();
        $this->postJson($path, [...$heartbeat, 'instance_id' => 'provider-host-02'])->assertForbidden();
        $this->postJson($path, [...$heartbeat, 'mesh_endpoint' => 'http://provider-host:8095'])->assertForbidden();
    } finally {
        putenv($previousSetting === false ? $setting : $setting.'='.$previousSetting);
        unlink($credential);
    }
});

test('a fixed roster elects one primary and loses it when quorum expires', function (): void {
    $this->travelTo(now()->setTimestamp(intdiv(now()->timestamp, 90) * 90 + 10));
    config(['celestia.mesh.election_nodes' => ['mesh-a', 'mesh-b', 'mesh-c']]);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('mesh-reader')->andReturn([
        'Scopes' => ['mesh.registry.read'], 'Permissions' => ['mesh.registry.read'],
    ]);

    $service = Server::factory()->create([
        'InfrastructureBootstrap' => ['service' => 'auth-api'],
        'InfrastructureScaling' => ['horizontal' => ['enabled' => true, 'min_replicas' => 1]],
    ]);
    $registry = Server::factory()->create([
        'ShardIdentifier' => 'infra.package-registry',
        'InfrastructureBootstrap' => ['service' => 'package-registry'],
    ]);
    DB::connection('AuthConnection')->getSchemaBuilder()->create('AttachedData', function (Blueprint $table): void {
        $table->string('AttachedOn');
        $table->string('AttachedOnIdentifier');
        $table->string('AttachedDataType');
        $table->text('AttachedData');
        $table->boolean('bIsPrimary');
    });
    $pin = ['environment' => 'development', 'deployment' => 'testing', 'service' => 'auth-api',
        'key' => 'auth-1.2.3', 'package' => 'net.epicnova.auth-api', 'version' => '1.2.3', 'sha256' => str_repeat('a', 64)];
    DB::connection('AuthConnection')->table('AttachedData')->insert([
        'AttachedOn' => 'Server', 'AttachedOnIdentifier' => $registry->getKey(),
        'AttachedDataType' => AttachableData::PACKAGE_INSTANCE_PINS, 'bIsPrimary' => true,
        'AttachedData' => json_encode(['revision' => 4, 'state' => ['assignments' => [
            $pin, [...$pin, 'instance' => 'legacy-1'], [...$pin, 'service' => 'other'],
        ]]], JSON_THROW_ON_ERROR),
    ]);

    $nodes = [];
    foreach (['mesh-a', 'mesh-b', 'mesh-c'] as $id) {
        $endpoint = 'https://'.$id.'.mesh.example.test';
        $capabilities = $id === 'mesh-b' ? ['mesh.primary', 'mesh.replica'] : ['mesh.primary'];
        $binding = ['endpoint' => $endpoint, 'capabilities' => $capabilities];
        if ($id === 'mesh-b') {
            $binding['replicas']['development:testing:auth-api'] = [
                'application_id' => $service->getKey(), 'registry_shard' => $registry->ShardIdentifier, 'package_id' => $pin['package'],
            ];
        }
        $profile = Server::factory()->create(['InfrastructureBootstrap' => ['mesh_registry' => [$id => $binding]]]);
        $client = OAuthClient::query()->create([
            'OAuthClientIdentifier' => (string) Str::uuid(), 'ClientName' => 'Mesh voter '.$id,
            'ClientSecretHash' => 'fixture', 'AllowedAudiences' => ['celestianova'], 'AllowedScopes' => ['mesh.registry.write'],
            'IsActive' => true, 'ApplicationIdentity' => $profile->getKey(),
        ]);
        $tokens->shouldReceive('resolvePayloadFromBearer')->with($id)->andReturn([
            'client_id' => $client->getKey(), 'sub' => ['client_id:'.$client->getKey()],
            'grant_type' => 'client_credentials', 'aud' => ['celestianova'], 'Scopes' => ['mesh.registry.write'],
        ]);
        $nodes[$id] = ['instance_id' => $id, 'mesh_endpoint' => $endpoint, 'health' => 'healthy', 'capabilities' => $capabilities];
    }

    $base = '/api/v1/celestia-instances';
    $term = $this->withToken('mesh-a')->postJson($base.'/heartbeat', $nodes['mesh-a'])
        ->assertOk()->assertJsonPath('election.candidate', 'mesh-a')->assertJsonPath('election.primary', null)->json('election.term');
    $vote = ['vote_term' => $term, 'vote_candidate' => 'mesh-a'];
    $this->postJson($base.'/heartbeat', [...$nodes['mesh-a'], ...$vote])
        ->assertOk()->assertJsonPath('election.primary', null)->assertJsonPath('election.votes', 1);
    $this->postJson($base.'/heartbeat', [...$nodes['mesh-a'], ...$vote])
        ->assertOk()->assertJsonPath('election.primary', null)->assertJsonPath('election.votes', 1);
    $this->withToken('mesh-b')->postJson($base.'/heartbeat', [...$nodes['mesh-b'], ...$vote, 'vote_term' => $term - 1])
        ->assertOk()->assertJsonPath('election.primary', null);
    $this->postJson($base.'/heartbeat', [...$nodes['mesh-b'], ...$vote])
        ->assertOk()->assertJsonPath('election.primary', 'mesh-a')->assertJsonPath('election.votes', 2);

    $path = '/api/v1/internal/celestia/replica-plan?worker=mesh-b&service=auth-api&environment=development&deployment=testing';
    $this->getJson($path)->assertOk()->assertJsonCount(1, 'assignments')->assertJsonPath('assignments.0', $pin)
        ->assertJsonPath('scaling.min_replicas', 1)->assertJsonPath('election.primary', 'mesh-a');
    $this->withToken('mesh-a')->getJson($path)->assertForbidden();

    // The active primary disappears. The surviving two nodes keep their leases alive.
    $this->travel(35)->seconds();
    $this->withToken('mesh-b')->postJson($base.'/heartbeat', [...$nodes['mesh-b'], ...$vote])->assertOk();
    $this->withToken('mesh-c')->postJson($base.'/heartbeat', [...$nodes['mesh-c'], ...$vote])->assertOk();
    $this->travel(11)->seconds();
    $this->withToken('mesh-reader')->getJson($base.'/election')->assertOk()->assertJsonPath('election.primary', null);
    $this->withToken('mesh-b')->getJson($path)->assertServiceUnavailable();

    $this->travelTo(now()->setTimestamp(($term + 1) * 90 - 5));
    $this->withToken('mesh-b')->postJson($base.'/heartbeat', [...$nodes['mesh-b'], ...$vote])->assertOk();
    $this->withToken('mesh-c')->postJson($base.'/heartbeat', [...$nodes['mesh-c'], ...$vote])->assertOk();
    $this->travel(6)->seconds();
    $this->withToken('mesh-b')->postJson($base.'/heartbeat', $nodes['mesh-b'])->assertOk()
        ->assertJsonPath('election.candidate', 'mesh-b');
    $nextVote = ['vote_term' => $term + 1, 'vote_candidate' => 'mesh-b'];
    $this->postJson($base.'/heartbeat', [...$nodes['mesh-b'], ...$nextVote])->assertOk()->assertJsonPath('election.primary', null);
    $this->withToken('mesh-c')->postJson($base.'/heartbeat', [...$nodes['mesh-c'], ...$nextVote])->assertOk()
        ->assertJsonPath('election.primary', 'mesh-b');
    $this->withToken('mesh-b')->getJson($path)->assertOk()->assertJsonPath('election.primary', 'mesh-b')
        ->assertJsonPath('election.term', $term + 1);
});
