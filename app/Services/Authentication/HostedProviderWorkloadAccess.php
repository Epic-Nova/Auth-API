<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\IssuedToken;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\BearerTokenService;
use App\Services\ServerInstanceAuthority;
use App\Services\ServerLoginService;
use App\Services\ServerWorkloadPrivileges;
use DomainException;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use SensitiveParameter;
use Throwable;

final class HostedProviderWorkloadAccess
{
    public const string AUDIENCE = 'com.epicnova.auth.provider-credentials';

    private const string PROVIDER_PATTERN = '/\Acom\.epicnova\.authentication_provider\.([a-z][a-z0-9-]{0,39})\z/';

    private const int LAUNCH_PERMIT_SECONDS = 300;

    public function __construct(
        private readonly BearerTokenService $tokens,
        private readonly ?ServerInstanceAuthority $authority = null,
    ) {}

    public function register(string $provider, string $shard, string $application): void
    {
        [$version, $digest] = $this->approvedPackage($provider);
        if (! preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shard)
            || $shard === self::AUDIENCE || ! Str::isUuid($application) || strtolower($application) !== $application) {
            throw new DomainException('A dedicated provider Shard and Application UUID are required.');
        }

        $this->transaction(function () use ($provider, $shard, $application, $version, $digest): void {
            $profile = $this->lockShard($shard, exclusive: true);
            $identity = $this->lockIdentity($profile, $application, exclusive: true);
            $definition = $this->lockProvider($provider, exclusive: true);
            $registration = $this->registrations()->where('ProviderIdentifier', $provider)->lockForUpdate()->first();
            $fields = [
                'ProviderIdentifier' => $provider,
                'AuthenticationProviderIdentifier' => $definition->getKey(),
                'ApplicationIdentifier' => $application,
                'ShardIdentifier' => $shard,
                'PackageVersion' => $version,
                'PackageDigest' => $digest,
            ];

            if ($registration !== null) {
                foreach ($fields as $field => $value) {
                    if ($registration->{$field} !== $value) {
                        throw new DomainException('Revoke the existing provider registration before binding a different release or identity.');
                    }
                }
            }

            if ($registration === null && $this->registrations()->where(function (Builder $query) use ($application, $shard): void {
                $query->where('ApplicationIdentifier', $application)->orWhere('ShardIdentifier', $shard);
            })->exists()) {
                throw new DomainException('The Application or Shard is already registered to a provider.');
            }

            $this->provisionPrivileges($provider, $identity);
            if ($registration === null) {
                $this->registrations()->insert(['RegistrationIdentifier' => (string) Str::ulid()] + $fields);
            }
        });
    }

    public function lease(string $provider, string $jti, string $instance, string $key, string $version, string $digest): void
    {
        $this->transaction(function () use ($provider, $jti, $instance, $key, $version, $digest): void {
            $registration = $this->lockRegistration($provider);
            $this->assertRelease($registration, $version, $digest);
            $claims = $this->lockToken($registration, $jti, exclusive: true);
            if ($claims['instance_id'] !== $instance || $claims['recipient_kid'] !== $key) {
                throw new DomainException('Deployment evidence must match the registered token instance and key.');
            }
            $this->assertActive($claims);
            $this->bindLease($registration, $claims);
        });
    }

    public function approveLaunch(string $provider, string $instance, string $version, string $digest): void
    {
        if (preg_match(ServerLoginService::IDENTIFIER_PATTERN, $instance) !== 1) {
            throw new DomainException('A canonical instance identifier is required.');
        }

        $this->transaction(function () use ($provider, $instance, $version, $digest): void {
            $registration = $this->lockRegistration($provider, exclusiveShard: true);
            $this->assertRelease($registration, $version, $digest);
            $issued = IssuedToken::query()->where('IssuedToAuthenticatable', $registration->ApplicationIdentifier)
                ->where('TokenType', IssuedToken::WORKLOAD_TYPE)->where('WorkloadInstanceIdentifier', $instance)
                ->sharedLock()->first(['IssuedTokenJTI']);
            if ($issued !== null || $this->launchPermits()->insertOrIgnore([
                'InstanceIdentifier' => $instance,
                'RegistrationIdentifier' => $registration->RegistrationIdentifier,
                'PackageVersion' => $version,
                'PackageDigest' => $digest,
                'ExpiresAt' => now()->addSeconds(self::LAUNCH_PERMIT_SECONDS),
            ]) !== 1) {
                throw new DomainException('A launch permit requires a new workload instance identifier.');
            }
        });
    }

    public function activateLaunchLease(#[SensitiveParameter] ?string $bearer, string $provider, string $version, string $digest): void
    {
        $claims = $this->authenticate($bearer, $provider);
        try {
            $this->transaction(function () use ($claims, $provider, $version, $digest): void {
                $registration = $this->lockRegistration($provider);
                $this->assertRelease($registration, $version, $digest);
                $current = $this->lockToken($registration, $claims['jti'], exclusive: true);
                if ($current !== $claims) {
                    throw new DomainException('The signed workload claims no longer match the token registry.');
                }

                $permitQuery = $this->launchPermits()->where('InstanceIdentifier', $claims['instance_id']);
                $permit = (clone $permitQuery)->lockForUpdate()->first();
                if ($permit === null || $permit->InstanceIdentifier !== $claims['instance_id']
                    || $permit->RegistrationIdentifier !== $registration->RegistrationIdentifier
                    || $permit->PackageVersion !== $version || ! hash_equals($permit->PackageDigest, $digest)
                    || ($permit->ConsumedTokenIdentifier !== null && $permit->ConsumedTokenIdentifier !== $claims['jti'])) {
                    throw new DomainException('The deployment requires a matching launch permit.');
                }
                $this->assertActive($claims);
                if (now()->greaterThanOrEqualTo(Carbon::parse($permit->ExpiresAt))) {
                    throw new DomainException('The launch permit expired.');
                }

                if ($permit->ConsumedTokenIdentifier !== null) {
                    $this->lockLease($registration, $claims);

                    return;
                }

                $this->bindLease($registration, $claims);
                $permitQuery->update(['ConsumedTokenIdentifier' => $claims['jti']]);
            });
        } catch (DomainException) {
            abort(403, 'The provider launch grant is unavailable.');
        }
    }

    private function assertRelease(object $registration, string $version, string $digest): void
    {
        if ($registration->PackageVersion !== $version || ! hash_equals($registration->PackageDigest, $digest)) {
            throw new DomainException('Deployment evidence must match the registered provider release.');
        }
    }

    private function bindLease(object $registration, array $claims): void
    {
        $lease = $this->leases()->where('TokenIdentifier', $claims['jti'])->lockForUpdate()->first();
        if ($lease === null) {
            $this->leases()->insert([
                'TokenIdentifier' => $claims['jti'],
                'RegistrationIdentifier' => $registration->RegistrationIdentifier,
                'InstanceIdentifier' => $claims['instance_id'],
                'KeyIdentifier' => $claims['recipient_kid'],
            ]);
        } elseif (! $this->matchesLease($lease, $registration, $claims)) {
            throw new DomainException('The token already has a different lease binding.');
        }
    }

    public function revoke(string $provider): void
    {
        $this->transaction(function () use ($provider): void {
            $registration = $this->registration($provider);
            Shard::query()->whereKey($registration->ShardIdentifier)->lockForUpdate()->first();
            $locked = $this->registrations()->where('RegistrationIdentifier', $registration->RegistrationIdentifier)->lockForUpdate()->first();
            if ($locked === null) {
                return;
            }

            DB::connection('RestrictionsConnection')->table('AuthenticatablePermissionReferences')
                ->where('AuthenticatableIdentifier', $registration->ApplicationIdentifier)
                ->where('PermissionIdentifier', $this->scope($provider).'.invoke')->delete();
            $this->registrations()->where('RegistrationIdentifier', $registration->RegistrationIdentifier)->delete();
        });
    }

    public function revokeLease(string $provider, string $jti): void
    {
        if (! preg_match('/\A[a-f0-9]{64}\z/', $jti)) {
            throw new DomainException('A valid workload JTI is required.');
        }

        $registration = $this->registration($provider);
        $this->leases()->where('RegistrationIdentifier', $registration->RegistrationIdentifier)
            ->where('TokenIdentifier', $jti)->delete();
    }

    /** @return array<string, mixed> */
    public function authenticate(#[SensitiveParameter] ?string $bearer, string $provider): array
    {
        abort_if($bearer === null || strlen($bearer) > 8192, 401, 'A valid provider workload token is required.');
        try {
            $claims = $this->tokens->resolvePayloadFromBearer($bearer, self::AUDIENCE);
        } catch (RuntimeException) {
            abort(401, 'A valid provider workload token is required.');
        }

        $privileges = $this->privileges($provider);
        abort_unless(preg_match(self::PROVIDER_PATTERN, $provider)
            && ($claims['token_use'] ?? null) === IssuedToken::WORKLOAD_USE
            && array_intersect_key($claims, $privileges) === $privileges, 403);

        return $claims;
    }

    /** Call in a RestrictionsConnection transaction enclosing an AuthConnection transaction. */
    public function lockForUse(string $provider, array $claims): object
    {
        try {
            $registration = $this->lockRegistration($provider);
            $current = $this->lockToken($registration, $claims['jti']);
            if ($current !== $claims) {
                throw new DomainException('The signed workload claims no longer match the token registry.');
            }
            $this->lockLease($registration, $claims);
            $this->assertActive($claims);

            return $registration;
        } catch (DomainException) {
            abort(403, 'The provider workload grant is unavailable.');
        }
    }

    /** Call in a RestrictionsConnection transaction enclosing an AuthConnection transaction. */
    public function lockForInvocation(string $provider, string $jti): object
    {
        $registration = $this->lockRegistration($provider);
        $claims = $this->lockToken($registration, $jti);
        $this->lockLease($registration, $claims);
        $this->assertActive($claims);

        return $registration;
    }

    private function lockRegistration(string $provider, bool $exclusiveShard = false): object
    {
        [$version, $digest] = $this->approvedPackage($provider);
        $found = $this->registration($provider);
        $shard = $this->lockShard($found->ShardIdentifier, $exclusiveShard);
        $registration = $this->registrations()->where('RegistrationIdentifier', $found->RegistrationIdentifier)->sharedLock()->first();
        if ($registration === null || $registration->ProviderIdentifier !== $provider
            || $registration->ShardIdentifier !== $shard->getKey() || $registration->PackageVersion !== $version
            || ! hash_equals($registration->PackageDigest, $digest)) {
            throw new DomainException('The registered provider release is no longer approved.');
        }

        $identity = $this->lockIdentity($shard, $registration->ApplicationIdentifier);
        if ($this->lockProvider($provider)->getKey() !== $registration->AuthenticationProviderIdentifier
            || ServerWorkloadPrivileges::resolve($identity) !== $this->privileges($provider)) {
            throw new DomainException('The current Application and Shard must retain the exact provider grant.');
        }

        return $registration;
    }

    /** @return array<string, mixed> */
    private function lockToken(object $registration, string $jti, bool $exclusive = false): array
    {
        if (! preg_match('/\A[a-f0-9]{64}\z/', $jti)) {
            throw new DomainException('A valid workload JTI is required.');
        }

        $token = IssuedToken::query()->lock($exclusive)->find($jti);
        if ($token === null || $token->getKey() !== $jti || ! $token->isWorkload()
            || $token->IssuedToAuthenticatable !== $registration->ApplicationIdentifier
            || $token->IssuedRefreshTokenJTI !== null || $token->TokenState !== 'Active' || $token->TokenExpiry->isPast()) {
            throw new DomainException('The token must be an active workload token for the registered Application.');
        }

        $claims = json_decode($token->TokenPayload, true, 12);
        $privileges = $this->privileges($registration->ProviderIdentifier);
        $now = now()->timestamp;
        if (! is_array($claims) || ($claims['jti'] ?? null) !== $jti || ($claims['token_use'] ?? null) !== IssuedToken::WORKLOAD_USE
            || ($claims['iss'] ?? null) !== config('auth.jwt.issuer')
            || ! is_int($claims['iat'] ?? null) || $claims['iat'] > $now || ! is_int($claims['nbf'] ?? null) || $claims['nbf'] > $now
            || ($claims['exp'] ?? null) !== $token->TokenExpiry->timestamp || $claims['exp'] <= $now
            || ($claims['sub'] ?? null) !== ['authenticatable_id:'.$registration->ApplicationIdentifier]
            || ($claims['application_id'] ?? null) !== $registration->ShardIdentifier
            || ! is_string($claims['instance_id'] ?? null) || $claims['instance_id'] !== $token->WorkloadInstanceIdentifier
            || ! preg_match(ServerLoginService::IDENTIFIER_PATTERN, $claims['instance_id'])
            || ! is_string($claims['recipient_kid'] ?? null) || ! preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z/', $claims['recipient_kid'])
            || array_intersect_key($claims, $privileges) !== $privileges) {
            throw new DomainException('The workload token does not match the registered provider grant.');
        }

        return $claims;
    }

    private function lockLease(object $registration, array $claims): void
    {
        $lease = $this->leases()->where('TokenIdentifier', $claims['jti'])->sharedLock()->first();
        if ($lease === null || ! $this->matchesLease($lease, $registration, $claims)) {
            throw new DomainException('The deployment has no matching hosted-provider lease.');
        }
    }

    private function matchesLease(object $lease, object $registration, array $claims): bool
    {
        return $lease->TokenIdentifier === $claims['jti'] && $lease->RegistrationIdentifier === $registration->RegistrationIdentifier
            && $lease->InstanceIdentifier === $claims['instance_id'] && $lease->KeyIdentifier === $claims['recipient_kid'];
    }

    private function assertActive(array $claims): void
    {
        try {
            $active = $this->authority?->isActive($claims['application_id'], $claims['instance_id'], $claims['recipient_kid']);
        } catch (Throwable $exception) {
            throw new DomainException('The workload instance authority is unavailable.', previous: $exception);
        }

        if ($active !== true) {
            throw new DomainException('The deployment must have an active KeyForge instance and recipient key.');
        }
    }

    private function lockShard(string $shard, bool $exclusive = false): Shard
    {
        $profile = Shard::query()->lock($exclusive)->find($shard);
        if ($profile?->getKey() !== $shard || ! $profile->bIsActive || ! $profile->bApplicationProgrammingInterface) {
            throw new DomainException('An active provider API Shard is required.');
        }

        return $profile;
    }

    private function lockIdentity(Shard $shard, string $application, bool $exclusive = false): Authenticatable
    {
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Application')->lock($exclusive)->find($application);
        if ($shard->ServerAuthenticatableIdentifier !== $application || $identity?->getKey() !== $application) {
            throw new DomainException('The Shard must belong to the active provider Application.');
        }

        return $identity;
    }

    private function lockProvider(string $provider, bool $exclusive = false): AuthenticationProvider
    {
        $definition = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $provider)->lock($exclusive)->first();
        if ($definition?->ProviderFriendlyIdentifier !== $provider || $definition->ProviderLocation !== 'Remote'
            || $definition->ProviderState !== 'PublicAvailable' || ! $definition->bCanUserLoginWithProvider) {
            throw new DomainException('An available hosted provider definition is required.');
        }

        return $definition;
    }

    /** @return array{string, string} */
    private function approvedPackage(string $provider): array
    {
        if (! preg_match(self::PROVIDER_PATTERN, $provider)) {
            throw new DomainException('A canonical hosted provider identifier is required.');
        }

        $package = config('authentication-providers.hosted_packages', [])[$provider] ?? [];
        $version = $package['version'] ?? null;
        $digest = $package['sha256'] ?? null;
        if (! is_string($version) || ! preg_match('/\A[0-9]{1,8}(?:\.[0-9]{1,8}){2}\z/', $version)
            || ! is_string($digest) || ! preg_match('/\A[a-f0-9]{64}\z/', $digest)) {
            throw new DomainException('The provider has no approved hosted release.');
        }

        return [$version, $digest];
    }

    private function provisionPrivileges(string $provider, Authenticatable $identity): void
    {
        $scopeId = $this->scope($provider);
        $permissionId = $scopeId.'.invoke';
        if ($identity->roles()->exists() || $identity->permissionCollections()->exists()
            || $identity->permissions()->where('Permissions.PermissionIdentifier', '<>', $permissionId)->exists()) {
            throw new DomainException('The provider Application must have only the dedicated credential privilege.');
        }

        $audience = Shard::query()->firstOrCreate(['ShardIdentifier' => self::AUDIENCE], [
            'ShardDescription' => 'Hosted provider credential invocations in the Auth API.',
            'ShardPublicKey' => '',
            'bEnableParentShardInheritance' => false,
            'bApplicationProgrammingInterface' => true,
            'bIsActive' => true,
        ]);
        $scope = Scope::query()->firstOrCreate(['ScopeIdentifier' => $scopeId], ['ScopeShard' => self::AUDIENCE]);
        $permission = Permission::query()->firstOrCreate(['PermissionIdentifier' => $permissionId], ['PermissionScope' => $scopeId]);

        if ($audience->getKey() !== self::AUDIENCE || $audience->ServerAuthenticatableIdentifier !== null
            || $audience->ParentShardIdentifier !== null || $scope->ScopeShard !== self::AUDIENCE
            || $permission->PermissionScope !== $scopeId || $permission->getRawOriginal('ParentPermission') !== null) {
            throw new DomainException('The provider scope or audience conflicts with an existing definition.');
        }

        DB::connection('RestrictionsConnection')->table('AuthenticatablePermissionReferences')->insertOrIgnore([
            'AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid(),
            'AuthenticatableIdentifier' => $identity->getKey(),
            'PermissionIdentifier' => $permissionId,
        ]);

        if (ServerWorkloadPrivileges::resolve($identity) !== $this->privileges($provider)) {
            throw new DomainException('The provider Application did not resolve to the exact credential privilege.');
        }
    }

    private function scope(string $provider): string
    {
        return 'auth.provider.credentials.'.substr($provider, strlen('com.epicnova.authentication_provider.'));
    }

    /** @return array{aud: list<string>, Scopes: list<string>, Permissions: list<string>, Roles: list<string>} */
    private function privileges(string $provider): array
    {
        $scope = $this->scope($provider);

        return ['aud' => [self::AUDIENCE], 'Scopes' => [$scope], 'Permissions' => [$scope.'.invoke'], 'Roles' => []];
    }

    private function registration(string $provider): object
    {
        $registration = $this->registrations()->useWritePdo()->where('ProviderIdentifier', $provider)->first();
        if ($registration?->ProviderIdentifier !== $provider) {
            throw new DomainException('No hosted provider registration matches the identifier.');
        }

        return $registration;
    }

    private function registrations(): Builder
    {
        return DB::connection('AuthConnection')->table('HostedProviderRegistrations');
    }

    private function leases(): Builder
    {
        return DB::connection('AuthConnection')->table('HostedProviderWorkloadLeases');
    }

    private function launchPermits(): Builder
    {
        return DB::connection('AuthConnection')->table('HostedProviderLaunchPermits');
    }

    private function transaction(callable $work): void
    {
        DB::connection('RestrictionsConnection')->transaction(fn () => DB::connection('AuthConnection')->transaction($work));
    }
}
