<?php

namespace App\Console\Commands;

use DomainException;
use Illuminate\Console\Command;
use Illuminate\Console\ConfirmableTrait;
use InvalidArgumentException;

final class InstallAuthCommand extends Command
{
    use ConfirmableTrait;

    protected $signature = 'infra:install-auth
        {--generate-missing-key : Generate a local APP_KEY only when none is configured}
        {--with-profile : Require the configured Auth API Application and private Shard}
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

        if ($this->option('with-profile') && blank(config('infrastructure.auth_profile_key_file'))) {
            $this->error('Configure the Auth API public profile key.');

            return self::INVALID;
        }

        try {
            return $this->call('db:seed', ['--database' => 'AuthConnection', '--force' => true]);
        } catch (DomainException|InvalidArgumentException $exception) {
            $this->error($exception->getMessage());

            return $exception instanceof InvalidArgumentException ? self::INVALID : self::FAILURE;
        }
    }
}
