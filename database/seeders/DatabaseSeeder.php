<?php

namespace Database\Seeders;

use App\Services\DashboardSchemaPublication;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\InfrastructureServerProfiles;
use Illuminate\Database\Seeder;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Schema;

class DatabaseSeeder extends Seeder
{
    /**
     * Seed the application's database.
     */
    public function run(EndpointSchemaPublication $publication, Router $router, InfrastructureServerProfiles $profiles): void
    {
        // The historical definitions migration runs before the Shard delivery columns exist.
        if ($profiles->configured() && Schema::connection('RestrictionsConnection')->hasColumn('Shards', 'InfrastructureVpnAccess')) {
            $profiles->seed();
        }

        $this->call([
            VpnProfileDefinitionSeeder::class,
            RoleSeeder::class, PermissionSeeder::class, ScopeSeeder::class,
            NovaVerseTeamSeeder::class,
            AuthenticationProviderSeeder::class, AuthenticationProviderParameterSeeder::class, AttachableDataSeeder::class,
        ]);
        $server = $publication->configuredServer();
        if ($server === null || ! $server->authenticatable()->exists()) {
            return;
        }

        $current = $publication->publishedSchema();
        $contracts = EndpointSchemaManifest::contracts();
        $dashboard = DashboardSchemaPublication::project(DashboardSchemaPublication::auth(), array_keys($contracts));
        if (! isset($current['generation']) || $current['operations'] != $contracts || ($current['dashboard'] ?? null) !== $dashboard) {
            $publication->publish($router);
        }
    }
}
