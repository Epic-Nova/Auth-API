<?php

namespace App\Services\Health;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\NetworkApplicationOwnership;
use DomainException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use SensitiveParameter;

/** Private client credentials grant. Probe tokens cannot authenticate as users or workloads. */
final class SyntheticProbeClient
{
    public const string NAME = 'Epic Nova Auth API status reporter';

    public const string AUDIENCE = 'nova.probes';

    public const string SCOPE = 'nova.probes.read';

    public const int TTL = 60;

    public function __construct(private NetworkApplicationOwnership $ownership) {}

    /** Invoked only inside the activated installation owner's registration transaction. */
    public function seed(string $owner): void
    {
        if (blank(config('infrastructure.probe_client_id_file')) && blank(config('infrastructure.probe_client_secret_file'))) {
            return;
        }

        [$id, $secret] = $this->credentials();
        $identity = Authenticatable::withTrashed()->lockForUpdate()->find($id);
        $client = OAuthClient::query()->lockForUpdate()->find($id);
        if ($client !== null) {
            if (! $this->matches($client, $identity, $id, $owner) || ($client->IsActive && ! Hash::check($secret, $client->ClientSecretHash))) {
                throw new DomainException('The status reporter conflicts with its existing registration.');
            }

            // Revocation persists across installation, upgrades and owner reconciliation.
            return;
        }
        if ($identity !== null || OAuthClient::query()->where('ClientName', self::NAME)->exists()) {
            throw new DomainException('The status reporter requires an unused dedicated Application UUID and client name.');
        }

        Authenticatable::query()->create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Application']);
        OAuthClient::query()->create([
            'OAuthClientIdentifier' => $id,
            'DeveloperOwnerId' => $owner,
            'ClientName' => self::NAME,
            'ClientSecretHash' => Hash::make($secret),
            'AllowedScopes' => [self::SCOPE],
            'AllowedAudiences' => [self::AUDIENCE],
            'AccessTokenTtlSeconds' => self::TTL,
            'IsActive' => true,
        ]);
    }

    /** @return array{string,string} */
    private function credentials(): array
    {
        $id = $this->read('probe_client_id_file', 36);
        $secret = $this->read('probe_client_secret_file', 64);
        if (! Str::isUuid($id, 4) || $id !== strtolower($id) || ! preg_match('/\A[a-f0-9]{64}\z/', $secret)) {
            throw new DomainException('Invalid status reporter credentials.');
        }

        return [$id, $secret];
    }

    private function read(string $option, int $length): string
    {
        $path = config('infrastructure.'.$option);
        $raw = is_string($path) && str_starts_with($path, '/') && is_file($path) && is_readable($path)
            ? file_get_contents($path, length: $length + 2) : false;

        return is_string($raw) && strlen($raw) <= $length + 1 ? rtrim($raw, "\n") : '';
    }

    private function matches(OAuthClient $client, ?Authenticatable $identity, string $id, string $owner): bool
    {
        return $identity?->getKey() === $id && ! $identity->trashed() && $identity->AuthenticatableType === 'Application'
            && $identity->ApplicationOwnerAccountIdentifier === null && $client->getKey() === $id
            && $client->DeveloperOwnerId === $owner && $client->ApplicationIdentity === null
            && $client->ClientName === self::NAME && $client->AllowedScopes === [self::SCOPE]
            && $client->AllowedAudiences === [self::AUDIENCE] && (int) $client->AccessTokenTtlSeconds === self::TTL;
    }

    public function ownedRegistration(string $owner): ?string
    {
        $id = $this->read('probe_client_id_file', 36);
        if (! Str::isUuid($id, 4) || BannedAuthenticatable::blocksGlobalAccess($owner)) {
            return null;
        }
        $record = OAuthClient::query()->find($id);

        return $record !== null && $this->matches($record, Authenticatable::query()->find($id), $id, $owner)
            && $this->claimed($owner) ? $id : null;
    }

    private function claimed(string $owner): bool
    {
        return DB::connection('AuthConnection')->table('OwnerReservations')->where('Singleton', 1)
            ->where('Network', config('infrastructure.auth_shard_identifier'))->where('AccountIdentifier', $owner)
            ->whereNotNull('ClaimedAt')->whereNull('CodeMac')->exists();
    }

    private function active(string $id): ?OAuthClient
    {
        $client = OAuthClient::query()->find($id);
        if (! $client?->IsActive || ! is_string($client->DeveloperOwnerId)) {
            return null;
        }
        $owner = $client->DeveloperOwnerId;

        return $this->matches($client, Authenticatable::query()->find($id), $id, $owner)
            && $this->claimed($owner)
            && $this->ownership->eligibleOwner($owner) && ! BannedAuthenticatable::blocksGlobalAccess($owner)
            && ! BannedAuthenticatable::blocksGlobalAccess($id) ? $client : null;
    }

    private function fingerprint(OAuthClient $client, #[SensitiveParameter] string $secret): string
    {
        return hash_hmac('sha256', implode('|', [self::AUDIENCE, self::SCOPE, $client->getKey(), $client->DeveloperOwnerId, $client->ClientSecretHash]), $secret);
    }

    private function cacheKey(#[SensitiveParameter] string $token): string
    {
        return 'auth:synthetic-probes:'.hash('sha256', $token);
    }

    public function issue(string $clientId, #[SensitiveParameter] string $clientSecret): ?string
    {
        [$id, $secret] = $this->credentials();
        if (! hash_equals($id, $clientId) || ! hash_equals($secret, $clientSecret)) {
            return null;
        }
        $client = $this->active($id);
        if ($client === null || ! Hash::check($secret, $client->ClientSecretHash)) {
            return null;
        }
        $token = Str::random(43);

        return Cache::put($this->cacheKey($token), $this->fingerprint($client, $secret), self::TTL) ? $token : null;
    }

    public function accepts(#[SensitiveParameter] string $token): bool
    {
        if (preg_match('/\A[A-Za-z0-9_-]{43}\z/', $token) !== 1) {
            return false;
        }
        $fingerprint = Cache::get($this->cacheKey($token));
        if (! is_string($fingerprint)) {
            return false;
        }
        [$id, $secret] = $this->credentials();
        $client = $this->active($id);

        return $client !== null && hash_equals($fingerprint, $this->fingerprint($client, $secret));
    }
}
