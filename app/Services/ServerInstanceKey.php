<?php

namespace App\Services;

final readonly class ServerInstanceKey
{
    public function __construct(
        public string $identifier,
        public string $publicKey,
    ) {}
}
