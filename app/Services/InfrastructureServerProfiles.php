<?php

namespace App\Services;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RoleScopeReference;
use App\Models\Authorisation\RoleShardReference;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\Health\SyntheticProbeClient;
use DomainException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use InvalidArgumentException;

final class InfrastructureServerProfiles
{
    private const string ROLE = 'com.epicnova.roles.infrastructure-auth-api';

    public function __construct(private NetworkApplicationOwnership $ownership, private SyntheticProbeClient $reporter) {}

    public function configured(): bool
    {
        return filled(config('infrastructure.auth_profile_key_file')) || filled(config('infrastructure.storage_profile_key_file'));
    }

    /** @return array<string, array{shard:string, id:string, key:string}> */
    private function profiles(): array
    {
        $profiles = ['auth' => $this->profile('auth_shard_identifier', 'auth_identity_uuid', 'auth_profile_key_file')];
        if (filled(config('infrastructure.storage_profile_key_file'))) {
            $storage = $this->profile('storage_catalog_shard', 'storage_catalog_application_uuid', 'storage_profile_key_file');
            $auth = $profiles['auth'];
            if (strcasecmp($auth['shard'], $storage['shard']) === 0 || $auth['id'] === $storage['id'] || $auth['key'] === $storage['key']) {
                throw new InvalidArgumentException('Storage requires its own Shard, Application UUID and public profile key.');
            }
            $profiles['storage'] = $storage;
        }

        return $profiles;
    }

    /** @return array{shard:string, id:string, key:string} */
    private function profile(string $shardConfig, string $identityConfig, string $fileConfig): array
    {
        $shard = (string) config('infrastructure.'.$shardConfig);
        $id = (string) config('infrastructure.'.$identityConfig);
        $file = (string) config('infrastructure.'.$fileConfig);
        $raw = is_file($file) && is_readable($file) ? file_get_contents($file, length: 8193) : false;
        $key = is_string($raw) && strlen($raw) <= 8192
            && preg_match('/\A-----BEGIN PUBLIC KEY-----\R[A-Za-z0-9+\/=\r\n]+-----END PUBLIC KEY-----\z/', trim($raw))
            ? openssl_pkey_get_public($raw) : false;
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if (! preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shard) || ! Str::isUuid($id) || ! is_array($details)
            || ($fileConfig === 'storage_profile_key_file' && ($id !== strtolower($id) || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048))) {
            throw new InvalidArgumentException('Configure the API Shard, dedicated Application UUID and public profile key for '.$fileConfig.'.');
        }

        return ['shard' => $shard, 'id' => strtolower($id), 'key' => trim($details['key'])];
    }

    public function seed(bool $reconcileOwner = true): void
    {
        $profiles = $this->profiles();
        DB::connection('RestrictionsConnection')->transaction(function () use ($profiles, $reconcileOwner): void {
            DB::connection('AuthConnection')->transaction(function () use ($profiles, $reconcileOwner): void {
                foreach ($profiles as $prefix => $profile) {
                    $shard = $this->register($prefix, $profile);
                    if ($prefix === 'auth') {
                        $this->seedAuthAudience($shard);
                    }
                }
                if ($reconcileOwner) {
                    $this->bindToActivatedOwner();
                }
            });
        });
    }

    /** @param array{shard:string, id:string, key:string} $profile */
    private function register(string $prefix, array $profile): Shard
    {
        ['id' => $id, 'shard' => $name, 'key' => $key] = $profile;
        $service = $prefix.'-api';
        $shard = Shard::query()->lockForUpdate()->find($name);
        $conflict = Shard::query()->where('ShardIdentifier', '!=', $name)
            ->where(fn ($query) => $query->where('ServerAuthenticatableIdentifier', $id)->orWhere('PublicRoutePrefix', $prefix)
                ->orWhere('InfrastructureBootstrap->service', $service))
            ->lockForUpdate()->first();
        if ($conflict !== null || ($shard !== null && ($shard->getKey() !== $name || ! $shard->bIsActive || ! $shard->bApplicationProgrammingInterface
            || $shard->ServerAuthenticatableIdentifier !== $id || trim($shard->ShardPublicKey) !== $key
            || ($shard->PublicRoutePrefix ?? $prefix) !== $prefix || ($shard->InfrastructureBootstrap['service'] ?? $service) !== $service))) {
            throw new DomainException("The $service Shard conflicts with an existing profile. Resolve this explicitly.");
        }

        $identity = Authenticatable::withTrashed()->lockForUpdate()->find($id);
        if (($identity !== null && ($identity->getKey() !== $id || $identity->trashed() || $identity->AuthenticatableType !== 'Application'))
            || ($identity !== null && $shard === null)
            || (Schema::connection('AuthConnection')->hasTable('OAuthClients') && OAuthClient::query()->whereKey($id)->exists())) {
            throw new DomainException("The $service Application conflicts with an existing identity.");
        }
        if ($identity === null) {
            Authenticatable::query()->create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Application']);
        }
        if ($shard === null) {
            $shard = (new Shard)->forceFill([
                'ShardIdentifier' => $name,
                'ShardDescription' => $prefix === 'auth' ? 'Auth API infrastructure workload' : 'Celestia Nova Storage API',
                'ShardPublicKey' => $key,
                'ServerAuthenticatableIdentifier' => $id,
                'bEnableParentShardInheritance' => false,
                'bApplicationProgrammingInterface' => true,
                'bIsActive' => true,
            ]);
        }
        $shard->forceFill([
            'PublicRoutePrefix' => $prefix,
            'InfrastructureVpnAccess' => $shard->InfrastructureVpnAccess ?? ShardVpnAccess::PrivateNetwork,
            'bInfrastructureRabbitPublicInbox' => $shard->bInfrastructureRabbitPublicInbox ?? ($prefix === 'auth' && Shard::supportsRabbitAddress($name)),
            'bInfrastructureRabbitPrivateQueue' => $shard->bInfrastructureRabbitPrivateQueue ?? false,
            'InfrastructureBootstrap' => ['service' => $service] + ($shard->InfrastructureBootstrap ?? []),
        ]);
        if ($shard->isDirty()) {
            $shard->saveOrFail();
        }

        return $shard;
    }

    /** Called inside both connection transactions, including the first successful owner activation. */
    public function bindToActivatedOwner(): void
    {
        if (! $this->configured()) {
            return;
        }
        $reservation = DB::connection('AuthConnection')->table('OwnerReservations')->where('Singleton', 1)->lockForUpdate()->first();
        if ($reservation === null || $reservation->ClaimedAt === null) {
            return;
        }
        $account = $reservation->AccountIdentifier;
        if ($reservation->Network !== config('infrastructure.auth_shard_identifier') || $reservation->CodeMac !== null
            || ! Str::isUuid($account) || BannedAuthenticatable::blocksGlobalAccess($account)) {
            throw new DomainException('The initial network owner is not eligible for profile management.');
        }
        foreach ($this->profiles() as $prefix => $profile) {
            $shard = Shard::query()->lockForUpdate()->find($profile['shard']);
            if ($shard === null || $shard->getKey() !== $profile['shard'] || $shard->ServerAuthenticatableIdentifier !== $profile['id']
                || $shard->publicRoutePrefix() !== $prefix || trim($shard->ShardPublicKey) !== $profile['key']
                || ($shard->InfrastructureBootstrap['service'] ?? null) !== $prefix.'-api'
                || ! $this->ownership->bind($profile['id'], $account)) {
                throw new DomainException("The $prefix profile cannot be assigned to the activated owner.");
            }
        }
        $this->reporter->seed($account);
    }

    private function seedAuthAudience(Shard $shard): void
    {
        $shardIdentifier = $shard->getKey();
        $identityIdentifier = $shard->ServerAuthenticatableIdentifier;
        $role = Role::query()->firstOrCreate(['RoleIdentifier' => self::ROLE]);
        if ($role->getKey() !== self::ROLE || $role->ParentRoleIdentifier !== null
            || Role::query()->where('ParentRoleIdentifier', self::ROLE)->exists()
            || AuthenticatableRoleReference::query()->where('RoleIdentifier', self::ROLE)
                ->where('AuthenticatableIdentifier', '!=', $identityIdentifier)->exists()
            || $role->scopes()->where(fn ($query) => $query
                ->whereNotIn('Scopes.ScopeIdentifier', InfrastructureAccessRequest::CAPABILITIES)
                ->orWhere('ScopeShard', '!=', $shardIdentifier))->exists()
            || $role->permissions()->exists() || $role->permissionCollections()->exists()
            || $role->shards()->where('Shards.ShardIdentifier', '!=', $shardIdentifier)->exists()) {
            throw new DomainException('The Auth API bootstrap role already grants other access.');
        }

        RoleShardReference::query()->firstOrCreate(
            ['RoleIdentifier' => self::ROLE, 'ShardIdentifier' => $shardIdentifier],
            ['RoleShardReferenceIdentifier' => (string) Str::ulid()],
        );
        AuthenticatableRoleReference::query()->firstOrCreate(
            ['AuthenticatableIdentifier' => $identityIdentifier, 'RoleIdentifier' => self::ROLE],
            ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
        );

        $bootstrap = $shard->InfrastructureBootstrap ?? [];
        if (config('infrastructure.demo_workload_access') === true
            && ($bootstrap['service'] ?? null) === 'auth-api' && ! array_key_exists('access', $bootstrap)) {
            $this->seedDemoAccess($shard, $bootstrap);
        }
    }

    private function seedDemoAccess(Shard $shard, array $bootstrap): void
    {
        foreach (InfrastructureAccessRequest::BOOTSTRAP_CAPABILITIES as $capability) {
            $scope = Scope::query()->firstOrCreate(
                ['ScopeIdentifier' => $capability],
                ['ScopeShard' => $shard->getKey()],
            );
            if ($scope->getKey() !== $capability || $scope->ScopeShard !== $shard->getKey()) {
                throw new DomainException('An infrastructure capability conflicts with an existing scope.');
            }
            RoleScopeReference::query()->firstOrCreate(
                ['RoleIdentifier' => self::ROLE, 'ScopeIdentifier' => $capability],
                ['RoleScopeReferenceIdentifier' => (string) Str::ulid()],
            );
        }

        $shard->forceFill(['InfrastructureBootstrap' => [...$bootstrap, 'access' => [
            'gateway' => ['config.read', 'config.write'],
            'kvs' => ['read' => ['app.'], 'write' => ['app.']],
        ]]])->save();
    }
}
