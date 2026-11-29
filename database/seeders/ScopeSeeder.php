<?php

namespace Database\Seeders;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authorisation\Scope;
use App\Services\EndpointSchemaPublication;
use Illuminate\Database\Seeder;

class ScopeSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(EndpointSchemaPublication $publication): void
    {
        $server = $publication->configuredServer();
        if ($server === null || ! $server->authenticatable()->exists()) {
            return;
        }

        $scopes = [...InfrastructureAccessRequest::BOOTSTRAP_CAPABILITIES,
            'portal.network.read', 'mesh.registry.read', 'mesh.registry.write', 'celestia.update.read'];
        foreach ($scopes as $identifier) {
            Scope::query()->firstOrCreate(['ScopeIdentifier' => $identifier], ['ScopeShard' => $server->ShardIdentifier]);
        }
    }
}
