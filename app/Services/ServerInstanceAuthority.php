<?php

namespace App\Services;

interface ServerInstanceAuthority
{
    /**
     * Return the KeyForge-managed public key for a fresh, authenticated shard deployment.
     * The instance identifier and key must each belong to one execution lifetime.
     * Reject ambiguous IPs unless the authenticated transport proves the exact deployment.
     * Return null for denied registrations. Bound I/O time and throw if freshness cannot be established.
     */
    public function authorizeLogin(string $shardIdentifier, string $instanceId, string $clientIp): ?ServerInstanceKey;

    /**
     * Confirm that the same deployment and KeyForge key are still active at validation time.
     * An authenticated termination must make this decision inactive before event delivery.
     * Bound I/O time and throw if freshness cannot be established.
     */
    public function isActive(string $shardIdentifier, string $instanceId, string $keyIdentifier): bool;
}
