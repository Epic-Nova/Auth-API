<?php

namespace App\Console\Commands;

use App\Services\NetworkApplicationOwnership;
use Illuminate\Console\Command;
use Illuminate\Support\Str;

class BindApplicationOwnerCommand extends Command
{
    protected $signature = 'nova:bind-application-owner {application : Existing Application UUID} {account : Active network administrator Account UUID}';

    protected $description = 'Assign an existing Application and its bound Shard profile to an active Account owner';

    public function handle(NetworkApplicationOwnership $ownership): int
    {
        $application = (string) $this->argument('application');
        $account = (string) $this->argument('account');
        if (! Str::isUuid($application) || ! Str::isUuid($account)) {
            $this->error('Provide valid Application and Account UUIDs.');

            return self::INVALID;
        }
        if (! $ownership->bind($application, $account)) {
            $this->error('The Application is unavailable, belongs to another Account, or the Account lacks the active network administrator role.');

            return self::FAILURE;
        }

        $this->info('Application owner bound.');

        return self::SUCCESS;
    }
}
