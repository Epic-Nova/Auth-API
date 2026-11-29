<?php

namespace App\Services\Identity;

readonly class NormalizedEmailIdentity
{
    public function __construct(
        public string $originalAddress,
        public string $deliveryAddress,
        public string $normalizedDomain,
        public string $canonicalAddress,
        public string $canonicalIdentityKey,
    ) {}
}
