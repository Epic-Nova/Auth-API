<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Console\ConfirmableTrait;

final class InstallAuthCommand extends Command
{
    use ConfirmableTrait;

    protected $signature = 'infra:install-auth
        {--generate-missing-key : Generate a local APP_KEY only when none is configured}
        {--with-profile : Initialize the configured Auth API Application and private Shard}
        {--force : Run in production without confirmation}';

    protected $description = 'Migrate Auth and Restrictions in order and seed network definitions';

    public function handle(): int
    {
        if (! $this->confirmToProceed()) {
            return self::FAILURE;
        }

        if ($this->option('generate-missing-key') && blank(config('app.key'))) {
            $this->call('key:generate');
            if (blank(config('app.key'))) {
                return self::FAILURE;
            }
        }

        foreach (['AuthConnection', 'RestrictionsConnection'] as $connection) {
            $result = $this->call('migrate', [
                '--database' => $connection,
                '--path' => ['database/migrations/'.$connection],
                '--force' => true,
            ]);
            if ($result !== self::SUCCESS) {
                return $result;
            }
        }

        if ($this->option('with-profile')) {
            $result = $this->call('infra:seed-auth');
            if ($result !== self::SUCCESS) {
                return $result;
            }
        }

        return $this->call('db:seed', ['--database' => 'AuthConnection', '--force' => true]);
    }
}
