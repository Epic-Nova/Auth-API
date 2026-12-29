<?php

namespace App\Console\Commands;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RoleScopeReference;
use App\Models\Authorisation\RoleShardReference;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\ServerLoginService;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

class SeedInfrastructureAuthCommand extends Command
{
    private const string ROLE = 'com.epicnova.roles.infrastructure-auth-api';

    protected $signature = 'infra:seed-auth';

    protected $description = 'Initialize the configured Auth API shard and its minimal workload audience';

    public function handle(): int
    {
        $shardIdentifier = (string) config('infrastructure.auth_shard_identifier');
        $identityIdentifier = (string) config('infrastructure.auth_identity_uuid');
        $keyFile = (string) config('infrastructure.auth_profile_key_file');
        $key = $keyFile !== '' && is_file($keyFile) ? @file_get_contents($keyFile, length: 8193) : false;
        if (! preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shardIdentifier) || ! Str::isUuid($identityIdentifier)
            || $key === false || strlen($key) > 8192
            || ! preg_match('/\A-----BEGIN PUBLIC KEY-----\R[A-Za-z0-9+\/=\r\n]+-----END PUBLIC KEY-----\z/', trim($key))
            || openssl_pkey_get_public($key) === false) {
            $this->error('Configure the Auth API shard, Application UUID and public profile key.');

            return self::INVALID;
        }
        $identityIdentifier = strtolower($identityIdentifier);

        try {
            DB::connection('RestrictionsConnection')->transaction(function () use ($shardIdentifier, $identityIdentifier, $key): void {
                $this->seed($shardIdentifier, $identityIdentifier, trim($key));
            });
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The Auth API infrastructure profile could not be initialized.');

            return self::FAILURE;
        }

        $this->info('Auth API workload shard is initialized.');

        return self::SUCCESS;
    }

    private function seed(string $shardIdentifier, string $identityIdentifier, string $key): void
    {
        $shard = Shard::query()->lockForUpdate()->find($shardIdentifier);
        if ($shard !== null && ($shard->getKey() !== $shardIdentifier || ! $shard->bIsActive || ! $shard->bApplicationProgrammingInterface
            || $shard->ServerAuthenticatableIdentifier !== $identityIdentifier || trim($shard->ShardPublicKey) !== $key)) {
            throw new DomainException('The Auth API shard conflicts with an existing profile. Resolve this explicitly.');
        }

        DB::connection('AuthConnection')->transaction(function () use ($shard, $shardIdentifier, $identityIdentifier, $key): void {
            $identity = Authenticatable::withTrashed()->lockForUpdate()->find($identityIdentifier);
            if ($identity !== null && ($identity->trashed() || $identity->AuthenticatableType !== 'Application')) {
                throw new DomainException('The Auth API identity conflicts with an existing identity.');
            }

            if ($identity === null) {
                Authenticatable::query()->create([
                    'AuthenticatableIdentifier' => $identityIdentifier,
                    'AuthenticatableType' => 'Application',
                ]);
            }

            if ($shard === null) {
                $shard = (new Shard)->forceFill([
                    'ShardIdentifier' => $shardIdentifier,
                    'ShardDescription' => 'Auth API infrastructure workload',
                    'ShardPublicKey' => $key,
                    'ServerAuthenticatableIdentifier' => $identityIdentifier,
                    'PublicRoutePrefix' => 'auth',
                    'InfrastructureVpnAccess' => ShardVpnAccess::PrivateNetwork,
                    'bInfrastructureRabbitPublicInbox' => Shard::supportsRabbitAddress($shardIdentifier),
                    'bInfrastructureRabbitPrivateQueue' => false,
                    'InfrastructureBootstrap' => ['service' => 'auth-api'],
                    'bEnableParentShardInheritance' => false,
                    'bApplicationProgrammingInterface' => true,
                    'bIsActive' => true,
                ]);
                $shard->save();
            } else {
                $shard->forceFill([
                    'PublicRoutePrefix' => $shard->PublicRoutePrefix ?? 'auth',
                    'InfrastructureVpnAccess' => $shard->InfrastructureVpnAccess ?? ShardVpnAccess::PrivateNetwork,
                    'bInfrastructureRabbitPublicInbox' => $shard->bInfrastructureRabbitPublicInbox ?? Shard::supportsRabbitAddress($shardIdentifier),
                    'bInfrastructureRabbitPrivateQueue' => $shard->bInfrastructureRabbitPrivateQueue ?? false,
                ]);
                if ($shard->isDirty()) {
                    $shard->save();
                }
            }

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
        });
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
