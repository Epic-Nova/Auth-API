<?php

namespace Database\Seeders;

use App\Models\Authorisation\Permission;
use App\Services\CdnContentAccess;
use Illuminate\Database\Seeder;

class PermissionSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        $permissions = [
            'AttachableData.Manage' => 'Manage generic attachment definitions and values subject to their rules.',
            'Auth.Session.Manage' => 'Manage issued access sessions and authentication update logs.',
            'mesh.registry.read' => 'Read Celestia mesh membership.',
            'mesh.registry.write' => 'Report Celestia mesh membership.',
            'celestia.update.read' => 'Read the Celestia update manifest.',
            CdnContentAccess::PORTAL_READ => 'Read CDN content according to the current asset policy.',
            CdnContentAccess::PORTAL_MANAGE_POLICY => 'Manage existing CDN policies in the permitted namespace.',
            'com.epicnova.permissions.deployments.gateway_bypass' => 'Access an authorized deployment instance directly.',
        ];
        foreach (['production', 'staging', 'development'] as $environment) {
            $permissions['com.epicnova.permissions.environments.'.$environment] = 'Access the '.$environment.' environment.';
        }
        foreach (['release', 'beta', 'alpha', 'testing'] as $deployment) {
            $permissions['com.epicnova.permissions.deployments.'.$deployment] = 'Access the '.$deployment.' deployment channel.';
        }

        foreach ($permissions as $identifier => $description) {
            Permission::query()->firstOrCreate(['PermissionIdentifier' => $identifier], ['PermissionDescription' => $description]);
        }
    }
}
