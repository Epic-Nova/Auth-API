<?php

namespace App\Console\Commands;

use App\Services\InfrastructureServerProfiles;
use DomainException;
use Illuminate\Console\Command;
use InvalidArgumentException;
use Throwable;

class SeedInfrastructureAuthCommand extends Command
{
    protected $signature = 'infra:seed-auth {--reconcile-owner : Bind configured profiles to the activated installation owner}';

    protected $description = 'Initialize the configured API server profiles and the minimal Auth workload audience';

    public function handle(InfrastructureServerProfiles $profiles): int
    {
        try {
            $profiles->seed($this->option('reconcile-owner'));
        } catch (InvalidArgumentException $exception) {
            $this->error($exception->getMessage());

            return self::INVALID;
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The infrastructure profiles could not be initialized.');

            return self::FAILURE;
        }

        $this->info('Configured API server profiles are initialized.');

        return self::SUCCESS;
    }
}
