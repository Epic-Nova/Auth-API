<?php

namespace App\Services;

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;

class ServerWorkloadPrivileges
{
    public static function resolve(Authenticatable $identity): array
    {
        $roleRelations = ['scopes', 'shards', 'permissions', 'permissionCollections.permissions'];
        $roles = $identity->roles()->with($roleRelations)->get()->toBase()->keyBy('RoleIdentifier');
        $parents = $roles->pluck('ParentRoleIdentifier')->filter()->unique()->diff($roles->keys());
        while ($parents->isNotEmpty()) {
            $ancestorRoles = Role::query()->with($roleRelations)->whereKey($parents->all())->get();
            $roles = $roles->merge($ancestorRoles->keyBy('RoleIdentifier'));
            $parents = $ancestorRoles->pluck('ParentRoleIdentifier')->filter()->unique()->diff($roles->keys());
        }

        $permissions = $identity->permissions()
            ->get()
            ->concat($roles->flatMap->permissions)
            ->concat($identity->permissionCollections()->with('permissions')->get()->flatMap->permissions)
            ->concat($roles->flatMap->permissionCollections->flatMap->permissions)
            ->where('bIsActive', true);
        $permissionScopes = Scope::query()->where('bIsActive', true)
            ->whereKey($permissions->pluck('PermissionScope')->filter()->unique()->values()->all())->get();
        $scopes = $roles->flatMap->scopes->where('bIsActive', true)->concat($permissionScopes);
        $shardIds = $scopes->pluck('ScopeShard')
            ->concat($roles->flatMap->shards->pluck('ShardIdentifier'))->unique()->values()->all();

        return [
            'aud' => self::shardAudiences($shardIds),
            'Scopes' => $scopes->pluck('ScopeIdentifier')->unique()->sort()->values()->all(),
            'Permissions' => $permissions->pluck('PermissionIdentifier')->unique()->sort()->values()->all(),
            'Roles' => $roles->keys()->sort()->values()->all(),
        ];
    }

    private static function shardAudiences(array $shardIds): array
    {
        $allowed = Shard::query()->where('bIsActive', true)->where('bApplicationProgrammingInterface', true);
        $frontier = (clone $allowed)->whereKey($shardIds)->pluck('ShardIdentifier');
        $audiences = $frontier;

        while ($frontier->isNotEmpty()) {
            $frontier = (clone $allowed)->where('bEnableParentShardInheritance', true)
                ->whereIn('ParentShardIdentifier', $frontier->all())->pluck('ShardIdentifier')->diff($audiences);
            $audiences = $audiences->concat($frontier);
        }

        return $audiences->sort()->values()->all();
    }
}
