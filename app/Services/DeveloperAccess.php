<?php

namespace App\Services;

use App\Models\Authentication\OAuthClient;
use App\Services\Health\SyntheticProbeClient;
use Illuminate\Database\Eloquent\Builder;

final readonly class DeveloperAccess
{
    public const string DEVELOPER = 'com.epicnova.roles.developer';

    public const string TRUSTED = 'com.epicnova.roles.trusted-developer';

    private function __construct(public ?string $owner, private ?string $tier, private ?string $probeId = null) {}

    public static function resolve(array $claims): ?self
    {
        $ownership = app(NetworkApplicationOwnership::class);
        if ($ownership->verifiedPlatformAdmin($claims)) {
            return new self(null, null);
        }
        foreach ([self::TRUSTED, self::DEVELOPER] as $role) {
            if ($account = $ownership->verifiedAccountWithRole($claims, $role)) {
                return new self($account->getKey(), $role);
            }
        }

        if (filled(config('infrastructure.probe_client_id_file')) && ($owner = $ownership->verifiedOwner($claims)) !== null) {
            $id = app(SyntheticProbeClient::class)->ownedRegistration($owner->getKey());
            if ($id !== null) {
                return new self($owner->getKey(), null, $id);
            }
        }

        return null;
    }

    public function canDiscover(string $operation): bool
    {
        return $this->probeId === null || in_array($operation,
            ['oauth-management.clients.list', 'oauth-management.clients.show', 'oauth-management.clients.update'], true);
    }

    public function clients(): Builder
    {
        return OAuthClient::query()
            ->when($this->owner, fn (Builder $query) => $query->where('DeveloperOwnerId', $this->owner))
            ->when($this->probeId, fn (Builder $query) => $query->whereKey($this->probeId));
    }

    public function check(array $input, ?OAuthClient $existing = null): void
    {
        if ($existing?->isSyntheticProbe()) {
            abort_unless(array_key_exists('active', $input) && ! $input['active'] && ! isset($input['client_secret'])
                && ($input['name'] ?? $existing->ClientName) === $existing->ClientName
                && ($input['scopes'] ?? $existing->AllowedScopes) === $existing->AllowedScopes
                && ($input['audiences'] ?? $existing->AllowedAudiences) === $existing->AllowedAudiences
                && (int) ($input['ttl_seconds'] ?? $existing->AccessTokenTtlSeconds) === (int) $existing->AccessTokenTtlSeconds,
                403, 'The dedicated status reporter can only be disabled.');

            return;
        }
        abort_if($this->probeId !== null || ($input['name'] ?? '') === SyntheticProbeClient::NAME
            || in_array(SyntheticProbeClient::AUDIENCE, $input['audiences'] ?? [], true)
            || in_array(SyntheticProbeClient::SCOPE, $input['scopes'] ?? [], true), 403);
        if ($this->owner === null) {
            return;
        }
        abort_unless(self::allowed($this->tier, $input['audiences'] ?? $existing?->AllowedAudiences ?? [],
            $input['scopes'] ?? $existing?->AllowedScopes ?? []), 403, 'This audience or scope requires approval.');
    }

    public static function permitsIssue(OAuthClient $client): bool
    {
        if ($client->isSyntheticProbe()) {
            return false;
        }
        if ($client->DeveloperOwnerId === null) {
            return true;
        }

        $ownership = app(NetworkApplicationOwnership::class);
        foreach ([self::TRUSTED, self::DEVELOPER] as $role) {
            if ($ownership->eligibleOwner($client->DeveloperOwnerId, role: $role)
                && self::allowed($role, $client->AllowedAudiences, $client->AllowedScopes)) {
                return true;
            }
        }

        return false;
    }

    private static function allowed(string $role, array $audiences, array $scopes): bool
    {
        $rules = config('developer.oauth')[$role] ?? [];
        foreach ($audiences as $audience) {
            if (array_diff($scopes, $rules[$audience] ?? []) !== []) {
                return false;
            }
        }

        return $audiences !== [] && $scopes !== [];
    }
}
