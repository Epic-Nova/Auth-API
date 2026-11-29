<?php

namespace App\Services\Health;

use Illuminate\Support\Facades\DB;
use PDO;
use RuntimeException;

class HealthDatabase
{
    public function run(string $name, callable $probe): mixed
    {
        $settings = config('database.connections.'.$name);
        if (! is_array($settings)) {
            throw new RuntimeException('Health database is not configured.');
        }
        $mysql = in_array($settings['driver'], ['mysql', 'mariadb'], true);
        $alias = $settings['driver'] === 'sqlite' ? $name : 'service_health_'.$name;
        $previous = config('database.connections.'.$alias);
        $oldReadTimeout = ini_get('mysqlnd.net_read_timeout');
        $settings['options'][PDO::ATTR_TIMEOUT] = 1;
        config()->set('database.connections.'.$alias, $settings);
        if ($mysql) {
            if (ini_set('mysqlnd.net_read_timeout', '1') === false) {
                config()->set('database.connections.'.$alias, $previous);
                throw new RuntimeException('A bounded database probe is unavailable.');
            }
            DB::purge($alias);
        }
        try {
            $connection = DB::connection($alias);
            if ($settings['driver'] === 'mariadb') {
                $connection->statement('SET SESSION max_statement_time=1');
            }

            return $probe($connection);
        } finally {
            if ($mysql) {
                DB::purge($alias);
                ini_set('mysqlnd.net_read_timeout', (string) $oldReadTimeout);
            }
            config()->set('database.connections.'.$alias, $previous);
        }
    }
}
