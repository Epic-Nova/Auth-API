<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\ConfigurationUrlParser;
use Symfony\Component\Mailer\Transport\Smtp\SmtpTransport;
use Throwable;

final class HealthSmtpProbeCommand extends Command
{
    protected $signature = 'service-health:smtp-probe';

    protected $description = 'Connect to the configured SMTP transport without sending email';

    public function handle(): int
    {
        if (config('mail.default') !== 'smtp') {
            return self::FAILURE;
        }

        try {
            $config = (new ConfigurationUrlParser)->parseConfiguration(config('mail.mailers.smtp'));
            $localMailpit = app()->environment('local') && ($config['host'] ?? null) === 'mailpit'
                && (int) ($config['port'] ?? 0) === 1025;
            $config['require_tls'] = ! $localMailpit;
            $config['timeout'] = 2;
            $transport = app('mail.manager')->createSymfonyTransport($config);
            if (! $transport instanceof SmtpTransport) {
                return self::FAILURE;
            }
            $transport->start();
            $transport->stop();

            return self::SUCCESS;
        } catch (Throwable) {
            return self::FAILURE;
        }
    }
}
