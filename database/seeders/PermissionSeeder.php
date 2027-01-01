<?php

namespace Database\Seeders;

use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\DeploymentPolicy;
use App\Services\CdnContentAccess;
use App\Services\ControllerCatalogue;
use Illuminate\Database\Seeder;

class PermissionSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        $permissions = app(ControllerCatalogue::class)->permissions() + [
            'AttachableData.Manage' => 'Manage generic attachment definitions and values subject to their rules.',
            'Auth.Session.Manage' => 'Manage issued access sessions and authentication update logs.',
            'mesh.registry.read' => 'Read Celestia mesh membership.',
            'mesh.registry.write' => 'Report Celestia mesh membership.',
            'celestia.update.read' => 'Read the Celestia update manifest.',
            CdnContentAccess::PORTAL_READ => 'Read CDN content according to the current asset policy.',
            CdnContentAccess::PORTAL_MANAGE_POLICY => 'Manage existing CDN policies in the permitted namespace.',
            DeploymentPolicy::BYPASS => 'Access an authorized deployment instance directly.',
        ];
        foreach (DeploymentPolicy::ENVIRONMENTS as $environment) {
            $permissions['com.epicnova.permissions.environments.'.$environment] = 'Access the '.$environment.' environment.';
        }
        foreach (DeploymentPolicy::DEPLOYMENTS as $deployment) {
            $permissions['com.epicnova.permissions.deployments.'.$deployment] = 'Access the '.$deployment.' deployment channel.';
        }
        foreach (DeploymentPolicy::configuredGrants('Permissions') as $identifier) {
            $permissions[$identifier] ??= 'Additional Gateway access requirement.';
        }

        foreach ($permissions as $identifier => $description) {
            Permission::query()->firstOrCreate(['PermissionIdentifier' => $identifier], ['PermissionDescription' => $description]);
        }

        $shards = Shard::query()->select('ShardIdentifier')
            ->where('bIsActive', true)->where('bApplicationProgrammingInterface', true)->lazyById();
        foreach ($shards as $shard) {
            if (DeploymentPolicy::validShard($shard->getKey())) {
                Permission::query()->firstOrCreate(
                    ['PermissionIdentifier' => DeploymentPolicy::shardPermission($shard->getKey())],
                    ['PermissionDescription' => 'Target the '.$shard->getKey().' API Shard from a Portal session.'],
                );
            }
        }
    }
}
