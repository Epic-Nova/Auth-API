<?php

namespace Database\Seeders;

use App\Http\Controllers\v1\ShardController;
use App\Models\Authorisation\Role;
use App\Services\Authentication\DeploymentPolicy;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Seeder;

class RoleSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        $roles = [ShardController::ADMIN_ROLE, NetworkApplicationOwnership::ROLE, 'TrustedApplicationsOnly',
            ...array_map(static fn (string $role): string => 'com.epicnova.roles.'.$role, [
                'developer', 'trusted-developer', 'lead-developer', 'release-manager', 'network-operator',
                'infrastructure-administrator', 'deployment-manager', 'keyforge-administrator', 'vpn-administrator',
                'storage-administrator', 'cdn-manager', 'mail-administrator', 'dns-administrator', 'security-administrator',
                'auditor', 'support', 'monitoring-operator', 'employee', 'contractor', 'partner',
            ]), ...DeploymentPolicy::configuredGrants('Roles')];
        foreach ($roles as $identifier) {
            Role::query()->firstOrCreate(['RoleIdentifier' => $identifier]);
        }
    }
}
