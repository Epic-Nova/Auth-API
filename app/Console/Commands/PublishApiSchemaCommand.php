<?php

namespace App\Console\Commands;

use App\Services\EndpointSchemaPublication;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Routing\Router;
use Throwable;

final class PublishApiSchemaCommand extends Command
{
    protected $signature = 'nova:publish-api-schema';

    protected $description = 'Publish the endpoint contract as an attachment of the configured Auth API Server Application';

    public function handle(EndpointSchemaPublication $publisher, Router $router): int
    {
        try {
            $count = $publisher->publish($router);
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The Auth API endpoint schema could not be published.');

            return self::FAILURE;
        }

        $this->info("Published {$count} Auth API endpoint contracts.");

        return self::SUCCESS;
    }
}
