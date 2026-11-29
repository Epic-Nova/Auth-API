<?php

namespace App\Services\Authentication;

use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Log;
use Throwable;

final class SendPasswordRecoveryEmail implements ShouldBeEncrypted, ShouldQueue
{
    use Queueable;

    public int $timeout = 10;

    public function __construct(
        private readonly string $identityKey,
        private readonly string $client,
        private readonly int $requestedAt,
    ) {
        $this->onQueue('auth-mail');
    }

    public function handle(PasswordResetService $recovery): void
    {
        if ($this->requestedAt >= now()->subMinutes(5)->timestamp) {
            $recovery->deliver($this->identityKey, $this->client);
        }
    }

    public function failed(?Throwable $exception): void
    {
        Log::warning('Nova ID password recovery job failed.');
    }
}
