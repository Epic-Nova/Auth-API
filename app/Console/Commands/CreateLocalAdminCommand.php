<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

class CreateLocalAdminCommand extends Command
{
    protected $signature = 'nova:local-admin {--name=Admin : Legacy name option}';

    protected $description = 'Provision the standard development Nova ID account';

    public function handle(): int
    {
        if ($this->option('name') !== 'Admin') {
            $this->error('The development sandbox uses the standard Nova ID fixture account.');

            return self::FAILURE;
        }

        return $this->call('infra:seed-dev-nova-id');
    }
}
