<?php

namespace App\Services;

use App\Models\Authentication\Server;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

final class NetworkInventory
{
    private const array ENVIRONMENTS = ['development' => 'sakuras-playtime', 'staging' => 'akiras-harbor', 'production' => 'yukichans-empire'];

    private const array DEPLOYMENTS = ['testing' => 'satorus-laboratory', 'alpha' => 'akitos-genesis', 'beta' => 'satoshis-venture', 'release' => 'hikarukuns-path'];

    /** @return array<string, mixed> */
    public function read(?int $revision = null): array
    {
        $query = DB::connection('AuthConnection')->table('NetworkInventoryRevisions');
        $row = $revision === null ? $query->orderByDesc('Revision')->first() : $query->where('Revision', $revision)->first();
        if ($row === null) {
            abort_if($revision !== null, 404);

            return ['revision' => 0, 'inventory' => null];
        }

        return [
            'revision' => (int) $row->Revision, 'actor' => $row->ActorIdentifier, 'created_at' => $row->CreatedAt,
            ...json_decode($row->Inventory, true, 16, JSON_THROW_ON_ERROR),
        ];
    }

    /**
     * @param  array<string, mixed>  $inventory
     * @return array<string, mixed>
     */
    public function store(array $inventory, int $expected, string $actor): array
    {
        $interfaces = $this->validateAddresses($inventory);
        $export = $this->routes($inventory['services'], $interfaces);
        $db = DB::connection('AuthConnection');

        try {
            return $db->transaction(function () use ($db, $inventory, $export, $expected, $actor): array {
                $rows = $db->table('NetworkInventoryRevisions');
                abort_if((int) (clone $rows)->orderByDesc('Revision')->value('Revision') !== $expected, 409, 'Reload the inventory before publishing.');
                $rows->insert([
                    'Revision' => $expected + 1,
                    'ActorIdentifier' => $actor,
                    'CreatedAt' => now(),
                    'Inventory' => json_encode(['inventory' => $inventory, 'export' => $export], JSON_THROW_ON_ERROR),
                ]);

                return $this->read($expected + 1);
            });
        } catch (UniqueConstraintViolationException) {
            abort(409, 'Another administrator committed this revision first.');
        }
    }

    private function check(bool $valid, string $field, string $message): void
    {
        if (! $valid) {
            throw ValidationException::withMessages(['inventory.'.$field => [$message]]);
        }
    }

    /** @return array{string,string} */
    private function range(string $prefix, int $index): array
    {
        $parts = explode('/', $prefix);
        $field = "networks.$index.prefix";
        $this->check(count($parts) === 2 && filter_var($parts[0], FILTER_VALIDATE_IP) !== false
            && preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $parts[1]) === 1, $field, 'Expected IPv4 or IPv6 CIDR.');
        $first = inet_pton($parts[0]);
        $bits = (int) $parts[1];
        $this->check($bits <= 8 * strlen($first), $field, 'Invalid prefix length.');
        $mask = '';
        for ($byte = 0; $byte < strlen($first); $byte++) {
            $mask .= chr((255 << (8 - min(8, max(0, $bits - $byte * 8)))) & 255);
        }
        $this->check(($first & $mask) === $first, $field, 'Use the network address of the prefix.');

        return [$first, $first | ~$mask];
    }

    /**
     * @param  array<string, mixed>  $inventory
     * @return array<string, array<string, string>>
     */
    private function validateAddresses(array $inventory): array
    {
        $hosts = array_column($inventory['hosts'], 'site', 'id');
        foreach (['networks', 'hosts'] as $type) {
            foreach ($inventory[$type] as $i => $item) {
                $this->check(in_array($item['site'], $inventory['sites'], true), "$type.$i.site", 'Unknown site.');
            }
        }
        $networks = $ranges = $interfaces = $addresses = [];
        foreach ($inventory['networks'] as $i => $network) {
            [$first, $last] = $this->range($network['prefix'], $i);
            $key = $network['vrf'].':'.strlen($first);
            foreach ($ranges[$key] ?? [] as [$low, $high]) {
                $this->check(strcmp($last, $low) < 0 || strcmp($first, $high) > 0, "networks.$i.prefix", 'Overlapping subnet in this VRF.');
            }
            $ranges[$key][] = [$first, $last];
            $networks[$network['id']] = [$network, $first, $last];
        }
        foreach ($inventory['interfaces'] as $i => $interface) {
            $field = "interfaces.$i";
            $this->check(isset($networks[$interface['network']]), "$field.network", 'Unknown subnet.');
            [$network, $first, $last] = $networks[$interface['network']];
            $this->check(($hosts[$interface['host_id']] ?? null) === $network['site'], "$field.host_id", 'Host must belong to this site.');
            $ip = inet_pton($interface['ip']);
            $key = $network['vrf'].':'.bin2hex($ip);
            $this->check(! isset($addresses[$key]), "$field.ip", 'Address already assigned in this VRF.');
            $this->check(strlen($ip) === strlen($first) && strcmp($ip, $first) >= 0 && strcmp($ip, $last) <= 0,
                "$field.ip", 'Address outside the selected subnet.');
            if (strlen($ip) === 4 && (ord($last[3]) - ord($first[3])) > 1) {
                $this->check($ip !== $first && $ip !== $last, "$field.ip", 'Reserved network or broadcast address.');
            }
            $addresses[$key] = true;
            $interfaces[$interface['id']] = $interface;
        }

        return $interfaces;
    }

    /**
     * @param  list<array<string, mixed>>  $services
     * @param  array<string, array<string, string>>  $interfaces
     * @return array<string, mixed>
     */
    private function routes(array $services, array $interfaces): array
    {
        $active = Server::query()->where('bIsActive', true)->whereKey(array_column($services, 'application_id'))
            ->get(['ServerAuthenticatableIdentifier', 'InfrastructureBootstrap'])->keyBy('ServerAuthenticatableIdentifier');
        $instances = $commands = $names = $ids = $ports = [];
        foreach ($services as $i => $service) {
            $field = "services.$i";
            $profile = $active->get($service['application_id']);
            $this->check($profile !== null, "$field.application_id", 'An active server profile is required.');
            $registered = $profile->InfrastructureBootstrap['service'] ?? null;
            $this->check($registered === null || $registered === $service['service'], "$field.service", 'Service differs from the server profile.');
            $this->check(isset($interfaces[$service['interface']]), "$field.interface", 'Unknown interface.');
            $host = $interfaces[$service['interface']]['host_id'];
            $environment = self::ENVIRONMENTS[$service['environment']];
            $deployment = self::DEPLOYMENTS[$service['deployment']];
            $name = $service['service'].'.'.$environment.'.'.$host.'.'.$deployment.'.epicnova.net';
            $id = $service['service'].':'.$service['id'];
            $this->check(! isset($names[$name]) && ! isset($ids[$id]), "$field.id", 'Duplicate service identity or DNS name.');
            $ids[$id] = $names[$name] = true;
            $this->check(! str_starts_with($host, 'cmd-'), $field, 'The cmd- prefix is reserved.');
            $this->check($service['tcp'] !== [] || $service['udp'] !== [], $field, 'Declare at least one endpoint.');
            foreach (['tcp', 'udp'] as $transport) {
                foreach ($service[$transport] as $port) {
                    $socket = $service['interface'].':'.$transport.':'.$port;
                    $this->check(! isset($ports[$socket]), "$field.$transport", 'Interface port already assigned.');
                    $ports[$socket] = true;
                }
            }
            $identity = ['service' => $service['service'], 'id' => $service['id'], 'host_id' => $host];
            if ($service['local']) {
                $this->check($service['environment'] === 'development' && $service['deployment'] === 'testing'
                    && strlen($host) <= 59 && in_array($service['service'], ['auth-api', 'celestia-primary', 'novacdnservice', 'novagatewayservice'], true),
                    $field, 'Command redirects require a registered Dev/Testing gateway service.');
                $commands[] = $identity + ['command_host_id' => 'cmd-'.$host];
            }
            $instances[] = $identity + ['environment' => $service['environment'], 'deployment' => $service['deployment'], 'hostname' => $name];
        }

        return ['schema_version' => 1, 'instances' => $instances, 'local_commands' => $commands];
    }
}
