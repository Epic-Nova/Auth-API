<?php

namespace Database\Seeders;

use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RolePermissionReference;
use App\Services\Authentication\NovaVerseTeam;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class NovaVerseTeamSeeder extends Seeder
{
    // Internal staff roles only. No account is assigned a role by this seed.
    public const STAFF = [
        'admin', 'network-administrator', 'employee', 'lead-developer', 'release-manager',
        'network-operator', 'infrastructure-administrator', 'deployment-manager',
        'vpn-administrator', 'security-administrator', 'monitoring-operator',
        'keyforge-administrator', 'storage-administrator', 'cdn-manager',
        'mail-administrator', 'dns-administrator', 'support',
    ];

    public function run(): void
    {
        DB::connection('RestrictionsConnection')->transaction(function (): void {
            foreach ([
                NovaVerseTeam::DASHBOARD => 'Open the NovaVerse team workspace and use team check-ins.',
                NovaVerseTeam::DOWNLOAD => 'Redeem an assigned personal dashboard VPN profile after recent sign-in.',
            ] as $id => $description) {
                $permission = Permission::query()->firstOrCreate(['PermissionIdentifier' => $id], ['PermissionDescription' => $description]);
                // A later catalog sync or reseed must never restore a withdrawn assignment.
                if (! $permission->wasRecentlyCreated) {
                    continue;
                }
                foreach (self::STAFF as $name) {
                    $role = Role::query()->firstOrCreate(['RoleIdentifier' => 'com.epicnova.roles.'.$name]);
                    RolePermissionReference::query()->create([
                        'RolePermissionReferenceIdentifier' => (string) Str::ulid(),
                        'PermissionIdentifier' => $id, 'RoleIdentifier' => $role->getKey(),
                    ]);
                }
            }
        });
    }
}
