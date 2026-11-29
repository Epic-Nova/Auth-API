<?php

namespace Database\Seeders;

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
            RoleSeeder::class, PermissionSeeder::class, ScopeSeeder::class,
            AuthenticationProviderSeeder::class, AuthenticationProviderParameterSeeder::class, AttachableDataSeeder::class,
        ]);
        $server = $publication->configuredServer();
        if ($server !== null && $server->authenticatable()->exists()) {
            $publication->publish($router);
        }
    }
}
