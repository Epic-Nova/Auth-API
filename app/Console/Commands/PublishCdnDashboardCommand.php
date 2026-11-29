<?php

namespace App\Console\Commands;

use App\Services\EndpointSchemaPublication;
use DomainException;
use Illuminate\Console\Command;

final class PublishCdnDashboardCommand extends Command
{
    protected $signature = 'nova:publish-cdn-dashboard {schema-file}';

    protected $description = 'Publish a typed dashboard on the Server Application bound to the active CDN API Shard';

    public function handle(EndpointSchemaPublication $publication): int
    {
        $path = (string) $this->argument('schema-file');
        $size = is_file($path) && is_readable($path) ? filesize($path) : false;
        if ($size === false || $size > 65536) {
            $this->error('Provide a readable CDN dashboard JSON file up to 64 KiB.');

            return self::INVALID;
        }

        try {
            $publication->publishCdnDashboard(json_decode((string) file_get_contents($path, length: 65536), true, 12));
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        }

        $this->info('CDN Dashboard schema published.');

        return self::SUCCESS;
    }
}
