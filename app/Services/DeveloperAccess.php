<?php

namespace App\Services;

use App\Models\Authentication\OAuthClient;
use Illuminate\Database\Eloquent\Builder;

final readonly class DeveloperAccess
{
    public const string DEVELOPER = 'com.epicnova.roles.developer';

    public const string TRUSTED = 'com.epicnova.roles.trusted-developer';

    private function __construct(public ?string $owner, private ?string $tier) {}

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

        return null;
    }

    public function clients(): Builder
    {
        return OAuthClient::query()->when($this->owner, fn (Builder $query) => $query->where('DeveloperOwnerId', $this->owner));
    }

    public function check(array $input, ?OAuthClient $existing = null): void
    {
        if ($this->owner === null) {
            return;
        }
        abort_unless(self::allowed($this->tier, $input['audiences'] ?? $existing?->AllowedAudiences ?? [],
            $input['scopes'] ?? $existing?->AllowedScopes ?? []), 403, 'This audience or scope requires approval.');
    }

    public static function permitsIssue(OAuthClient $client): bool
    {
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
