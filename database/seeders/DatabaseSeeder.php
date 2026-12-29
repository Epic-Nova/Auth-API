<?php

namespace Database\Seeders;

use App\Services\DashboardSchemaPublication;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use Illuminate\Database\Seeder;
use Illuminate\Routing\Router;

class DatabaseSeeder extends Seeder
{
    /**
     * Seed the application's database.
     */
    public function run(EndpointSchemaPublication $publication, Router $router): void
    {
        $this->call([
            VpnProfileDefinitionSeeder::class,
            RoleSeeder::class, PermissionSeeder::class, ScopeSeeder::class,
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
