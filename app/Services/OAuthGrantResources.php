<?php

namespace App\Services;

use App\Models\Authentication\Account;
use App\Models\Authentication\OAuthClient;

final class OAuthGrantResources
{
    public const string ID = '/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\z/';

    public function __construct(private NetworkApplicationOwnership $ownership) {}

    /** @return list<array{type:string,id:string,label:string}> */
    public function available(Account $owner, ?string $profile, string $zone): array
    {
        if ($zone === OAuthGrantCatalog::PERSONAL) {
            $id = $owner->getKey();
            $resources = [];
            foreach (['identity' => 'My identity', 'account' => 'My account', 'session' => 'My sessions', 'vpn' => 'My VPN profiles'] as $type => $label) {
                $resources[] = compact('id', 'type', 'label');
            }
            if ($profile !== null) {
                $resources[] = ['type' => 'profile', 'id' => $profile, 'label' => 'My selected profile'];
            }
            foreach (OAuthClient::query()->where('DeveloperOwnerId', $id)->where('IsActive', true)->orderBy('OAuthClientIdentifier')->limit(123)->get() as $client) {
                if ($client->isSyntheticProbe()) {
                    continue;
                }
                $resources[] = ['type' => 'application', 'id' => $client->getKey(), 'label' => 'My application '.$client->getKey()];
            }

            return $resources;
        }

        if ($zone !== OAuthGrantCatalog::NETWORK) {
            return [];
        }

        $resources = $this->networkInventory();
        foreach ($this->ownership->page($owner, 1, 128)['data'] as $app) {
            $id = $app['application_id'];
            $resources['application/'.$id] ??= ['type' => 'application', 'id' => $id, 'label' => 'Application '.$id];
            if ($app['shard_active']) {
                $resources['server/'.$id] ??= ['type' => 'server', 'id' => $id, 'label' => 'Server '.$id];
            }
        }

        return array_slice(array_values($resources), 0, 128);
    }

    /** The inventory is mounted by the operator. Reject the entire file on any malformed row. */
    private function networkInventory(): array
    {
        $path = config('developer.grant_resources_file');
        if (! is_string($path) || ! str_starts_with($path, '/') || ! is_file($path) || is_link($path) || ! is_readable($path)) {
            return [];
        }

        $bytes = file_get_contents($path, length: 65537);
        if (! is_string($bytes) || strlen($bytes) > 65536) {
            return [];
        }
        $items = json_decode($bytes, false, 5);
        if (! is_array($items) || count($items) > 128) {
            return [];
        }

        $types = [];
        foreach (OAuthGrantCatalog::access() as $pair) {
            if (in_array(OAuthGrantCatalog::NETWORK, $pair['zones'], true)) {
                $types[$pair['type']] = true;
            }
        }
        $result = [];
        foreach ($items as $item) {
            if (! is_object($item) || count((array) $item) !== 3 || ! is_string($item->type ?? null) || ! isset($types[$item->type])
                || ! is_string($item->id ?? null) || ! preg_match(self::ID, $item->id)
                || ! is_string($item->label ?? null) || trim($item->label) === '' || ! preg_match('/\A[^\p{C}\p{Zl}\p{Zp}]{1,96}\z/u', $item->label)
                || isset($result[$item->type.'/'.$item->id])) {
                return [];
            }
            $result[$item->type.'/'.$item->id] = ['type' => $item->type, 'id' => $item->id, 'label' => $item->label];
        }

        return $result;
    }
}
