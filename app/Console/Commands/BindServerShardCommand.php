<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\ServerLoginService;
use Illuminate\Console\Command;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class BindServerShardCommand extends Command
{
    protected $signature = 'nova:bind-server-shard
        {shard : Registered shard identifier}
        {authenticatable : Existing Application UUID}
        {--route-prefix= : Set a unique lowercase public route prefix on an active API Shard}
        {--vpn-access= : Set the declared VPN network to public, private or both}
        {--rabbit-public-inbox= : Set the shared internal RabbitMQ inbox to on or off}
        {--rabbit-private-queue= : Set the dedicated RabbitMQ queue to on or off}';

    protected $description = 'Bind a shard server profile to an existing Application identity';

    public function handle(): int
    {
        $shardIdentifier = (string) $this->argument('shard');
        $identityIdentifier = (string) $this->argument('authenticatable');
        $routePrefix = $this->option('route-prefix');
        if (! preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shardIdentifier) || ! Str::isUuid($identityIdentifier)) {
            $this->error('Provide a valid shard identifier and Application UUID.');

            return self::INVALID;
        }

        if ($routePrefix !== null && ! Shard::validPublicRoutePrefix($routePrefix)) {
            $this->error('Provide a lowercase route prefix of 1–32 letters, digits or hyphens beginning with a letter.');

            return self::INVALID;
        }

        $attributes = [];
        $vpnAccess = $this->option('vpn-access');
        if ($vpnAccess !== null) {
            $access = ShardVpnAccess::tryFrom($vpnAccess);
            if ($access === null) {
                $this->error('VPN access must be public, private or both.');

                return self::INVALID;
            }
            $attributes['InfrastructureVpnAccess'] = $access;
        }

        foreach (['rabbit-public-inbox' => 'bInfrastructureRabbitPublicInbox', 'rabbit-private-queue' => 'bInfrastructureRabbitPrivateQueue'] as $option => $field) {
            $value = $this->option($option);
            if ($value === null) {
                continue;
            }
            if (! in_array($value, ['on', 'off'], true) || ($value === 'on' && ! Shard::supportsRabbitAddress($shardIdentifier))) {
                $this->error('RabbitMQ settings accept on or off, and enabling delivery requires a valid lowercase RabbitMQ Shard address.');

                return self::INVALID;
            }
            $attributes[$field] = $value === 'on';
        }

        try {
            $error = $this->bind($shardIdentifier, $identityIdentifier, $routePrefix, $attributes);
        } catch (UniqueConstraintViolationException) {
            $error = 'The Shard, Application or route prefix is already bound.';
        }

        if ($error !== null) {
            $this->error($error);

            return self::FAILURE;
        }

        $this->info('Shard server profile bound.');

        return self::SUCCESS;
    }

    private function bind(string $shardIdentifier, string $identityIdentifier, ?string $routePrefix, array $attributes): ?string
    {
        return DB::connection('RestrictionsConnection')->transaction(function () use ($shardIdentifier, $identityIdentifier, $routePrefix, $attributes): ?string {
            $shard = Shard::query()->lockForUpdate()->find($shardIdentifier);
            if ($shard?->getKey() !== $shardIdentifier) {
                return 'Shard not found.';
            }

            if ($routePrefix !== null && (! $shard->bIsActive || ! $shard->bApplicationProgrammingInterface)) {
                return 'A route prefix requires an active API Shard.';
            }

            if ($attributes !== [] && ! $shard->bIsActive) {
                return 'Network delivery settings require an active Shard.';
            }

            return DB::connection('AuthConnection')->transaction(function () use ($shard, $identityIdentifier, $routePrefix, $attributes): ?string {
                $identity = Authenticatable::query()->where('AuthenticatableType', 'Application')->lockForUpdate()->find($identityIdentifier);
                if ($identity === null) {
                    return 'An active Application identity is required.';
                }

                $alreadyBound = $shard->ServerAuthenticatableIdentifier === $identity->getKey();
                if (! $alreadyBound && ($shard->ServerAuthenticatableIdentifier !== null
                    || Shard::query()->where('ServerAuthenticatableIdentifier', $identity->getKey())->exists())) {
                    return 'The shard or Application is already bound.';
                }

                $attributes['ServerAuthenticatableIdentifier'] = $identity->getKey();
                if ($routePrefix !== null) {
                    $attributes['PublicRoutePrefix'] = $routePrefix;
                }
                $shard->forceFill($attributes)->save();

                return null;
            });
        });
    }
}
