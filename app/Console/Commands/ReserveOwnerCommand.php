<?php

namespace App\Console\Commands;

use App\Services\Authentication\OwnerReservation;
use Illuminate\Console\Command;
use Throwable;

final class ReserveOwnerCommand extends Command
{
    protected $signature = 'infra:reserve-owner {--network=} {--account=}';

    protected $description = 'Reserve the first network owner using one email address on private stdin';

    public function handle(OwnerReservation $reservation): int
    {
        try {
            $input = $this->input->getStream() ?? STDIN;
            $email = rtrim((string) fgets($input, 257), "\r\n");
            $code = $reservation->reserve((string) $this->option('network'), (string) $this->option('account'), $email);
        } catch (Throwable) {
            $this->getOutput()->getErrorStyle()->error('Owner reservation refused. Check the email, account, shard and bootstrap state.');

            return self::FAILURE;
        }
        $this->line($code);

        return self::SUCCESS;
    }
}
