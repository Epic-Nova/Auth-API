<?php

namespace Database\Seeders;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\CdnContentAccess;
use App\Services\ControllerCatalogue;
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

        $scopes = ['com.epicnova.apps.read', ...array_column(app(ControllerCatalogue::class)->entries(), 'id'), ...InfrastructureAccessRequest::CAPABILITIES, NativeOperatorAccess::SCOPE,
            'portal.network.read', 'mesh.registry.read', 'mesh.registry.write', 'celestia.update.read'];
        foreach ($scopes as $identifier) {
            Scope::query()->firstOrCreate(['ScopeIdentifier' => $identifier], ['ScopeShard' => $server->ShardIdentifier]);
        }

        if (Shard::query()->whereKey(CdnContentAccess::AUDIENCE)->where('bIsActive', true)
            ->where('bApplicationProgrammingInterface', true)->value('ShardIdentifier') === CdnContentAccess::AUDIENCE) {
            Scope::query()->firstOrCreate(['ScopeIdentifier' => CdnContentAccess::CAPABILITY], ['ScopeShard' => CdnContentAccess::AUDIENCE]);
        }
    }
}
