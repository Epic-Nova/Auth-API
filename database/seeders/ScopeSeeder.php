<?php

namespace Database\Seeders;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\CdnContentAccess;
use App\Services\ControllerCatalogue;
use App\Services\EndpointSchemaPublication;
use App\Services\OAuthGrantCatalog;
use DomainException;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;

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

        $this->seedOAuthGrants($server->ShardIdentifier);

        if (Shard::query()->whereKey(CdnContentAccess::AUDIENCE)->where('bIsActive', true)
            ->where('bApplicationProgrammingInterface', true)->value('ShardIdentifier') === CdnContentAccess::AUDIENCE) {
            Scope::query()->firstOrCreate(['ScopeIdentifier' => CdnContentAccess::CAPABILITY], ['ScopeShard' => CdnContentAccess::AUDIENCE]);
        }
    }

    /** Pair each permission with its scope after the Auth shard exists. Never assign either to a principal. */
    private function seedOAuthGrants(string $shard): void
    {
        DB::connection('RestrictionsConnection')->transaction(function () use ($shard): void {
            $access = OAuthGrantCatalog::access();
            $scopes = Scope::query()->whereKey(array_column($access, 'scope'))->pluck('ScopeShard', 'ScopeIdentifier');
            $permissions = Permission::query()->whereKey(array_column($access, 'permission'))->pluck('PermissionScope', 'PermissionIdentifier');
            $newScopes = [];
            $newPermissions = [];
            foreach ($access as $row) {
                $scope = $row['scope'];
                $permission = $row['permission'];
                if (! $scopes->has($scope)) {
                    $newScopes[] = ['ScopeIdentifier' => $scope, 'ScopeShard' => $shard, 'ScopeDescription' => $row['label']];
                } elseif ($scopes->get($scope) !== $shard) {
                    throw new DomainException("OAuth scope {$scope} belongs to another shard.");
                }

                if (! $permissions->has($permission)) {
                    $newPermissions[] = ['PermissionIdentifier' => $permission, 'PermissionScope' => $scope, 'PermissionDescription' => $row['label']];
                } elseif ($permissions->get($permission) !== $scope) {
                    throw new DomainException("OAuth permission {$permission} conflicts with its catalog scope.");
                }
            }

            Scope::query()->insert($newScopes);
            Permission::query()->insert($newPermissions);
        });
    }
}
