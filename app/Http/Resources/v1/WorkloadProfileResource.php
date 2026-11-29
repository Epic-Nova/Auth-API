<?php

namespace App\Http\Resources\v1;

use App\Models\Authentication\Server;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Illuminate\Support\Arr;

class WorkloadProfileResource extends JsonResource
{
    public static $wrap = null;

    public function toArray(Request $request): array
    {
        /** @var Server $server */
        $server = $this->resource;

        return [
            'shard_id' => $server->ShardIdentifier,
            'route_prefix' => $server->publicRoutePrefix(),
            'vpn_access' => $server->InfrastructureVpnAccess?->value,
            'vpn_memberships' => array_values(array_filter(
                is_array($server->InfrastructureVpnMemberships) ? $server->InfrastructureVpnMemberships : [],
                fn (mixed $membership): bool => $this->isIdentifier($membership),
            )),
            'rabbitmq' => $this->rabbitmq($server),
            'package_registry' => $this->registryLocator($server->InfrastructureRegistryLocator),
            'scaling' => (object) $this->scaling($server->InfrastructureScaling),
            'bootstrap' => (object) $this->bootstrap($server->InfrastructureBootstrap),
        ];
    }

    /** @return array{public_exchange: ?string, public_routing_key: ?string, private_exchange: ?string, private_queue: ?string} */
    private function rabbitmq(Server $server): array
    {
        $shard = $server->ShardIdentifier;
        $valid = Server::supportsRabbitAddress($shard);
        $public = $valid && $server->bInfrastructureRabbitPublicInbox === true;
        $private = $valid && $server->bInfrastructureRabbitPrivateQueue === true;

        return [
            'public_exchange' => $public ? 'celestia.public' : null,
            'public_routing_key' => $public ? 'celestia.public.'.$shard : null,
            'private_exchange' => $private ? 'celestia.private' : null,
            'private_queue' => $private ? 'celestia.private.'.$shard : null,
        ];
    }

    private function scaling(mixed $metadata): array
    {
        if (! is_array($metadata)) {
            return [];
        }

        $scaling = array_filter(
            Arr::only($metadata, ['min_replicas', 'max_replicas', 'scale_up_percent', 'scale_down_percent', 'consecutive_samples', 'cooldown_seconds', 'max_sample_age_seconds']),
            static fn (mixed $value): bool => is_int($value) && $value >= 0,
        );

        if (is_bool($metadata['enabled'] ?? null)) {
            $scaling['enabled'] = $metadata['enabled'];
        }

        foreach (['cpu_millicores', 'memory_bytes'] as $resource) {
            if (! is_array($metadata[$resource] ?? null)) {
                continue;
            }

            $range = array_filter(
                Arr::only($metadata[$resource], ['minimum', 'maximum', 'step']),
                static fn (mixed $value): bool => is_int($value) && $value > 0,
            );

            if ($range !== []) {
                $scaling[$resource] = $range;
            }
        }

        if (is_array($metadata['horizontal'] ?? null)) {
            $horizontal = array_filter(Arr::only($metadata['horizontal'], [
                'min_replicas', 'max_replicas', 'scale_up_percent', 'scale_down_percent', 'cooldown_seconds',
            ]), static fn (mixed $value): bool => is_int($value) && $value >= 0);
            if (is_bool($metadata['horizontal']['enabled'] ?? null)) {
                $horizontal['enabled'] = $metadata['horizontal']['enabled'];
            }
            $scaling['horizontal'] = (object) $horizontal;
        }

        return $scaling;
    }

    private function bootstrap(mixed $metadata): array
    {
        if (! is_array($metadata)) {
            return [];
        }

        $bootstrap = array_filter(
            Arr::only($metadata, ['service', 'package_id']),
            fn (mixed $value): bool => $this->isIdentifier($value),
        );

        if (in_array($metadata['channel'] ?? null, ['development', 'stable', 'beta', 'canary'], true)) {
            $bootstrap['channel'] = $metadata['channel'];
        }

        if (is_bool($metadata['enabled'] ?? null)) {
            $bootstrap['enabled'] = $metadata['enabled'];
        }

        return $bootstrap;
    }

    private function isIdentifier(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z/', $value) === 1;
    }

    private function registryLocator(?string $locator): ?string
    {
        if ($locator === null || strlen($locator) > 512 || filter_var($locator, FILTER_VALIDATE_URL) === false) {
            return null;
        }

        $parts = parse_url($locator);
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        if (($parts['scheme'] ?? null) !== 'https' && rtrim($locator, '/') !== 'http://registry:8080/packages') {
            return null;
        }

        return $locator;
    }
}
