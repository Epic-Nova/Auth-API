<?php

namespace App\Console\Commands;

use App\Services\Authentication\HostedProviderCredentialAccess;
use Illuminate\Console\Command;

final class PruneHostedProviderCredentialInvocationsCommand extends Command
{
    protected $signature = 'nova:prune-hosted-provider-credential-invocations';

    protected $description = 'Remove expired hosted-provider consents and their staged credential replacements';

    public function handle(HostedProviderCredentialAccess $credentials): int
    {
        $removed = $credentials->pruneExpired();
        $this->info("Removed {$removed} expired hosted-provider credential invocations.");

        return self::SUCCESS;
    }
}
