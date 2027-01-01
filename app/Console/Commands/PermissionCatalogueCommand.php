<?php

namespace App\Console\Commands;

use App\Services\ControllerCatalogue;
use Database\Seeders\PermissionSeeder;
use Database\Seeders\RoleSeeder;
use Database\Seeders\ScopeSeeder;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

class PermissionCatalogueCommand extends Command
{
    protected $signature = 'auth:permissions {--sync : Insert missing identifiers only} {--json : Output all controller mappings}';

    protected $description = 'Discover API scopes and field permissions without assigning grants';

    public function handle(ControllerCatalogue $catalogue): int
    {
        if ($this->option('sync')) {
            DB::connection('RestrictionsConnection')->transaction(function (): void {
                foreach ([RoleSeeder::class, PermissionSeeder::class, ScopeSeeder::class] as $class) {
                    app()->call([app($class), 'run']);
                }
            });
        }
        $entries = $catalogue->entries();
        $this->line($this->option('json') ? json_encode($entries, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) :
            count($entries).' controller routes · '.count($catalogue->permissions()).' permission definitions · no assignments');

        return self::SUCCESS;
    }
}
