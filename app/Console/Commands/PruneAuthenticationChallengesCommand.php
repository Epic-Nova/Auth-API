<?php

namespace App\Console\Commands;

use App\Services\Authentication\AccountSettingsTickets;
use App\Services\Authentication\ChallengeProgressStore;
use Illuminate\Console\Command;

final class PruneAuthenticationChallengesCommand extends Command
{
    protected $signature = 'nova:prune-authentication-challenges';

    protected $description = 'Remove expired sign-in progress and account settings tickets';

    public function handle(ChallengeProgressStore $store, AccountSettingsTickets $accountSettings): int
    {
        $count = $store->prune();
        $tickets = $accountSettings->prune();
        $this->info("Removed {$count} expired second-factor sign-in records and {$tickets} expired account settings tickets.");

        return self::SUCCESS;
    }
}
