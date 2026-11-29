<?php

namespace Database\Seeders;

use App\Http\Controllers\v1\ShardController;
use App\Models\Authorisation\Role;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Seeder;

class RoleSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        foreach ([ShardController::ADMIN_ROLE, NetworkApplicationOwnership::ROLE, 'TrustedApplicationsOnly'] as $identifier) {
            Role::query()->firstOrCreate(['RoleIdentifier' => $identifier]);
        }
    }
}
