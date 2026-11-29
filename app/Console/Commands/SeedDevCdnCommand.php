<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Shard;
use App\Services\ServerLoginService;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

final class SeedDevCdnCommand extends Command
{
    protected $signature = 'infra:seed-cdn {shard} {application-uuid} {public-key-file}';

    protected $description = 'Register an isolated CDN Shard and Server Application in the development sandbox';

    public function handle(): int
    {
        if (! app()->environment(['local', 'development', 'testing']) || config('infrastructure.dev_sandbox') !== 'development') {
            $this->error('This command requires the development sandbox.');

            return self::FAILURE;
        }

        $shardIdentifier = (string) $this->argument('shard');
        $application = strtolower((string) $this->argument('application-uuid'));
        $key = $this->publicKey((string) $this->argument('public-key-file'));
        if (! preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shardIdentifier)
            || ! Str::isUuid($application) || $key === null
            || $application === strtolower((string) config('infrastructure.auth_identity_uuid'))
            || $shardIdentifier === config('infrastructure.auth_shard_identifier')) {
            $this->error('Provide a dedicated CDN Shard, Application UUID and RSA public profile key.');

            return self::INVALID;
        }

        try {
            DB::connection('RestrictionsConnection')->transaction(function () use ($shardIdentifier, $application, $key): void {
                $this->register($shardIdentifier, $application, $key);
            }, 3);
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The development CDN profile could not be registered.');

            return self::FAILURE;
        }

        $this->info('Development CDN Shard and Server Application are registered.');

        return self::SUCCESS;
    }

    private function register(string $shardIdentifier, string $application, string $key): void
    {
        $shard = Shard::query()->lockForUpdate()->find($shardIdentifier);
        $binding = Shard::query()->where(function ($query) use ($application): void {
            $query->where('PublicRoutePrefix', 'cdn')->orWhere('ServerAuthenticatableIdentifier', $application);
        })->lockForUpdate()->get();

        if ($binding->contains(fn (Shard $row) => $row->getKey() !== $shardIdentifier)
            || ($shard !== null && ($shard->getKey() !== $shardIdentifier || ! $shard->bIsActive
                || ! $shard->bApplicationProgrammingInterface || $shard->publicRoutePrefix() !== 'cdn'
                || $shard->ServerAuthenticatableIdentifier !== $application || trim($shard->ShardPublicKey) !== $key
                || $shard->ParentShardIdentifier !== null || $shard->bEnableParentShardInheritance
                || $shard->InfrastructureBootstrap !== ['service' => 'cdn']))) {
            throw new DomainException('The CDN route or identity conflicts with an existing Shard.');
        }

        DB::connection('AuthConnection')->transaction(function () use ($shard, $shardIdentifier, $application, $key): void {
            $identity = Authenticatable::withTrashed()->lockForUpdate()->find($application);
            if (($shard === null) !== ($identity === null)
                || ($identity !== null && ($identity->getKey() !== $application || $identity->trashed()
                    || $identity->AuthenticatableType !== 'Application'))) {
                throw new DomainException('The CDN Application conflicts with an existing identity.');
            }
            if ($shard !== null) {
                return;
            }

            Authenticatable::query()->create([
                'AuthenticatableIdentifier' => $application,
                'AuthenticatableType' => 'Application',
            ]);
            (new Shard)->forceFill([
                'ShardIdentifier' => $shardIdentifier,
                'ShardDescription' => 'Celestia Nova CDN',
                'ShardPublicKey' => $key,
                'ServerAuthenticatableIdentifier' => $application,
                'PublicRoutePrefix' => 'cdn',
                'InfrastructureBootstrap' => ['service' => 'cdn'],
                'bEnableParentShardInheritance' => false,
                'bApplicationProgrammingInterface' => true,
                'bIsActive' => true,
            ])->save();
        });
    }

    private function publicKey(string $file): ?string
    {
        $raw = is_file($file) && is_readable($file) ? file_get_contents($file, length: 8193) : false;
        if (! is_string($raw) || strlen($raw) > 8192
            || preg_match('/\A-----BEGIN PUBLIC KEY-----\R[A-Za-z0-9+\/=\r\n]+-----END PUBLIC KEY-----\z/', trim($raw)) !== 1) {
            return null;
        }

        $key = openssl_pkey_get_public($raw);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        return is_array($details) && $details['type'] === OPENSSL_KEYTYPE_RSA && $details['bits'] >= 2048
            ? trim($details['key'])
            : null;
    }
}
