<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\RoleScopeReference;
use App\Models\Authorisation\RoleShardReference;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\NetworkApplicationOwnership;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

final class SeedPackageRegistryCommand extends Command
{
    private const string ROLE = 'com.epicnova.roles.package-registry-workload';

    private const array SCOPES = ['keyforge.kvs.read', 'keyforge.kvs.write'];

    private const array BOOTSTRAP = [
        'service' => 'package-registry',
        'access' => ['kvs' => ['read' => ['registry.s3.'], 'write' => ['registry.s3.']]],
    ];

    protected $signature = 'infra:seed-package-registry {shard} {application-uuid} {owner-uuid} {public-key-file}';

    protected $description = 'Register a privately hosted Package Registry and its scoped KeyForge access';

    public function handle(NetworkApplicationOwnership $ownership): int
    {
        $shard = (string) $this->argument('shard');
        $application = strtolower((string) $this->argument('application-uuid'));
        $owner = strtolower((string) $this->argument('owner-uuid'));
        $authorityShard = (string) config('infrastructure.auth_shard_identifier');
        $publicKey = $this->readPublicKey((string) $this->argument('public-key-file'));
        if (preg_match('/\A[a-z0-9][a-z0-9._-]{1,95}\z/', $shard) !== 1 || ! Str::isUuid($application)
            || ! Str::isUuid($owner) || $application === $owner || $authorityShard === '' || $shard === $authorityShard
            || $application === strtolower((string) config('infrastructure.auth_identity_uuid')) || $publicKey === null) {
            $this->error('Provide a dedicated registry Shard, Application, owner and RSA public profile key.');

            return self::INVALID;
        }

        try {
            DB::connection('RestrictionsConnection')->transaction(
                fn () => $this->register($ownership, $authorityShard, $shard, $application, $owner, $publicKey),
                3,
            );
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The package registry workload profile could not be registered.');

            return self::FAILURE;
        }

        $this->info('The package registry workload profile is registered.');

        return self::SUCCESS;
    }

    private function register(
        NetworkApplicationOwnership $ownership,
        string $authorityShard,
        string $shardIdentifier,
        string $application,
        string $owner,
        string $publicKey,
    ): void {
        $authority = Shard::query()->lockForUpdate()->find($authorityShard);
        if ($authority?->getKey() !== $authorityShard || ! $authority->bIsActive || ! $authority->bApplicationProgrammingInterface) {
            throw new DomainException('Register the Auth API authority before the registry.');
        }

        $shard = Shard::query()->lockForUpdate()->find($shardIdentifier);
        $other = Shard::query()->where('ServerAuthenticatableIdentifier', $application)->lockForUpdate()->first();
        if (($other && $other->getKey() !== $shardIdentifier)
            || ($shard && ($shard->getKey() !== $shardIdentifier || $shard->ServerAuthenticatableIdentifier !== $application
                || trim($shard->ShardPublicKey) !== $publicKey || ! $shard->bIsActive || ! $shard->bApplicationProgrammingInterface
                || $shard->bEnableParentShardInheritance || $shard->ParentShardIdentifier !== null
                || $shard->InfrastructureVpnAccess !== ShardVpnAccess::PrivateNetwork
                || $shard->InfrastructureBootstrap !== self::BOOTSTRAP))) {
            throw new DomainException('The registry conflicts with an existing Shard profile.');
        }

        $role = Role::query()->firstOrCreate(['RoleIdentifier' => self::ROLE]);
        if ($role->getKey() !== self::ROLE || $role->ParentRoleIdentifier !== null || $role->permissions()->exists()
            || $role->permissionCollections()->exists()
            || $role->shards()->where('Shards.ShardIdentifier', '!=', $shardIdentifier)->exists()
            || $role->scopes()->whereNotIn('Scopes.ScopeIdentifier', self::SCOPES)->exists()
            || AuthenticatableRoleReference::query()->where('RoleIdentifier', self::ROLE)
                ->where('AuthenticatableIdentifier', '!=', $application)->exists()) {
            throw new DomainException('The package registry role is assigned or grants conflicting access.');
        }

        DB::connection('AuthConnection')->transaction(function () use ($ownership, $authorityShard, $shard, $shardIdentifier, $application, $owner, $publicKey): void {
            $identity = Authenticatable::withTrashed()->lockForUpdate()->find($application);
            if ($identity && ($identity->getKey() !== $application || $identity->trashed()
                || $identity->AuthenticatableType !== 'Application' || ($shard === null && $identity->ApplicationOwnerAccountIdentifier !== $owner))) {
                throw new DomainException('The registry Application conflicts with an existing identity.');
            }
            if ($shard && ! $identity) {
                throw new DomainException('The existing registry Shard has no Application.');
            }
            if (! $identity) {
                $identity = Authenticatable::query()->create([
                    'AuthenticatableIdentifier' => $application,
                    'AuthenticatableType' => 'Application',
                ]);
            }
            if (! $ownership->bind($application, $owner)) {
                throw new DomainException('The registry must belong to an active network administrator Account.');
            }

            if (! $shard) {
                (new Shard)->forceFill([
                    'ShardIdentifier' => $shardIdentifier,
                    'ShardDescription' => 'Epic Nova Package Registry',
                    'ShardPublicKey' => $publicKey,
                    'ServerAuthenticatableIdentifier' => $application,
                    'InfrastructureVpnAccess' => ShardVpnAccess::PrivateNetwork,
                    'InfrastructureBootstrap' => self::BOOTSTRAP,
                    'bEnableParentShardInheritance' => false,
                    'bApplicationProgrammingInterface' => true,
                    'bIsActive' => true,
                ])->save();
            }
            foreach (self::SCOPES as $capability) {
                $scope = Scope::query()->firstOrCreate(
                    ['ScopeIdentifier' => $capability],
                    ['ScopeShard' => $authorityShard, 'bIsActive' => true],
                );
                if ($scope->getKey() !== $capability || $scope->ScopeShard !== $authorityShard || ! $scope->bIsActive) {
                    throw new DomainException('A KeyForge scope conflicts with the configured Auth authority.');
                }
                RoleScopeReference::query()->firstOrCreate(
                    ['RoleIdentifier' => self::ROLE, 'ScopeIdentifier' => $capability],
                    ['RoleScopeReferenceIdentifier' => (string) Str::ulid()],
                );
            }
            RoleShardReference::query()->firstOrCreate(
                ['RoleIdentifier' => self::ROLE, 'ShardIdentifier' => $shardIdentifier],
                ['RoleShardReferenceIdentifier' => (string) Str::ulid()],
            );
            AuthenticatableRoleReference::query()->firstOrCreate(
                ['AuthenticatableIdentifier' => $identity->getKey(), 'RoleIdentifier' => self::ROLE],
                ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
            );
        });
    }

    private function readPublicKey(string $path): ?string
    {
        $pem = is_file($path) ? @file_get_contents($path, length: 8193) : false;
        if ($pem === false || strlen($pem) > 8192 || ! str_starts_with($pem, '-----BEGIN PUBLIC KEY-----')) {
            return null;
        }

        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        return is_array($details) && $details['type'] === OPENSSL_KEYTYPE_RSA && $details['bits'] >= 2048
            ? trim($details['key']) : null;
    }
}
