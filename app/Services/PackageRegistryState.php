<?php

namespace App\Services;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\Server;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use JsonException;
use stdClass;

final class PackageRegistryState
{
    private const int SETTINGS_LIMIT = 16384;

    private const int CATALOG_LIMIT = 1048576;

    public function read(Server $server): array
    {
        return $this->load($server);
    }

    public function store(Server $server, string $body): array
    {
        abort_if(strlen($body) > self::SETTINGS_LIMIT + self::CATALOG_LIMIT, 413);
        try {
            $input = json_decode($body, false, 12, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            abort(422, 'Invalid registry state.');
        }

        abort_unless($input instanceof stdClass
            && $this->exactKeys($input, ['expected_revision', 'storage', 'destinations'])
            && is_int($input->expected_revision) && $input->expected_revision >= 0, 422);
        $this->validateState($input->storage, $input->destinations);

        return DB::connection('AuthConnection')->transaction(function () use ($server, $input): array {
            abort_unless($server->authenticatable()->lockForUpdate()->first()?->getKey() === $server->getKey(), 403);
            $current = $this->load($server);
            abort_unless($current['revision'] === $input->expected_revision, 409, 'The registry configuration changed.');
            $revision = $current['revision'] + 1;
            $settings = ['revision' => $revision, 'storage' => $input->storage];
            $catalog = ['revision' => $revision, 'destinations' => $input->destinations];
            $this->publish($server, AttachableData::PACKAGE_STORAGE, $settings, self::SETTINGS_LIMIT);
            $this->publish($server, AttachableData::PACKAGE_CATALOG, $catalog, self::CATALOG_LIMIT);

            return [...$settings, 'destinations' => $input->destinations];
        }, 3);
    }

    private function load(Server $server): array
    {
        $records = $this->attachments($server)->whereIn('AttachedDataType', [AttachableData::PACKAGE_STORAGE, AttachableData::PACKAGE_CATALOG])
            ->get(['AttachedDataType', 'AttachedData'])->keyBy('AttachedDataType');
        if ($records->isEmpty()) {
            return ['revision' => 0, 'storage' => ['schema_version' => 1, 'selected' => 'mounted', 'configs' => (object) []],
                'destinations' => (object) []];
        }

        $storage = $records->get(AttachableData::PACKAGE_STORAGE)?->AttachedData;
        $catalog = $records->get(AttachableData::PACKAGE_CATALOG)?->AttachedData;
        abort_unless(is_string($storage) && is_string($catalog)
            && strlen($storage) <= self::SETTINGS_LIMIT && strlen($catalog) <= self::CATALOG_LIMIT, 503);
        $settings = json_decode($storage);
        $versions = json_decode($catalog);
        abort_unless($settings instanceof stdClass && $versions instanceof stdClass
            && is_int($settings->revision ?? null) && $settings->revision >= 1
            && $settings->revision === ($versions->revision ?? null)
            && ($settings->storage ?? null) instanceof stdClass && ($versions->destinations ?? null) instanceof stdClass, 503);

        return ['revision' => $settings->revision, 'storage' => $settings->storage, 'destinations' => $versions->destinations];
    }

    private function publish(Server $server, string $type, array $value, int $limit): void
    {
        $definition = AttachableData::query()->whereKey($type)->where('AttachableDataCategory', 'Package Registry')
            ->where('AttachableForType', AttachmentTarget::Server->value)->where('AccessType', 'NoAccess')
            ->where('bCanHaveMultiple', false)->first();
        abort_unless($definition !== null && $definition->MaxAllowedCharacters === $limit, 503);
        $json = json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        abort_if(strlen($json) > $limit, 413);

        AttachedData::query()->updateOrCreate([
            'AttachedOn' => AttachmentTarget::Server->value,
            'AttachedOnIdentifier' => $server->getKey(),
            'AttachedDataType' => $type,
        ], ['AttachedData' => $json, 'bIsPrimary' => true]);
    }

    private function attachments(Server $server): Builder
    {
        return AttachedData::query()->where('AttachedOn', AttachmentTarget::Server->value)
            ->where('AttachedOnIdentifier', $server->getKey())->where('bIsPrimary', true);
    }

    private function validateState(mixed $storage, mixed $destinations): void
    {
        $providers = ['mounted', 'cdn', 's3'];
        abort_unless($storage instanceof stdClass && $this->exactKeys($storage, ['schema_version', 'selected', 'configs'])
            && $storage->schema_version === 1 && in_array($storage->selected, $providers, true)
            && $storage->configs instanceof stdClass && array_diff(array_keys(get_object_vars($storage->configs)), ['s3']) === []
            && $destinations instanceof stdClass && count(get_object_vars($destinations)) <= 5000, 422);

        if ($storage->selected === 's3' || property_exists($storage->configs, 's3')) {
            abort_unless($this->validS3($storage->configs->s3 ?? null), 422);
        }

        foreach (get_object_vars($destinations) as $key => $destination) {
            abort_unless(is_string($key) && ! str_contains($key, '..') && preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,145}\z/', $key) === 1
                && $destination instanceof stdClass && in_array($destination->provider ?? null, $providers, true)
                && is_string($destination->digest ?? null) && preg_match('/\A[a-f0-9]{64}\z/', $destination->digest) === 1
                && is_int($destination->size ?? null) && $destination->size >= 1 && $destination->size <= 134217728, 422);

            $s3 = $destination->provider === 's3';
            abort_unless($this->exactKeys($destination, $s3 ? ['provider', 'config', 'digest', 'size'] : ['provider', 'digest', 'size'])
                && (! $s3 || $this->validS3($destination->config)), 422);
        }
    }

    private function validS3(mixed $config): bool
    {
        return $config instanceof stdClass && $this->exactKeys($config, ['region', 'bucket', 'prefix', 'credentialRef'])
            && is_string($config->region) && preg_match('/\A[a-z]{2}(?:-[a-z0-9]+){2,5}\z/', $config->region) === 1
            && is_string($config->bucket) && preg_match('/\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\z/', $config->bucket) === 1
            && is_string($config->prefix) && strlen($config->prefix) <= 180
            && ($config->prefix === '' || preg_match('/\A[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*\z/', $config->prefix) === 1)
            && is_string($config->credentialRef) && preg_match('/\Aregistry\.s3\.[a-f0-9]{32}\z/', $config->credentialRef) === 1;
    }

    private function exactKeys(stdClass $object, array $keys): bool
    {
        $current = array_keys(get_object_vars($object));

        return count($current) === count($keys) && array_diff($current, $keys) === [];
    }
}
