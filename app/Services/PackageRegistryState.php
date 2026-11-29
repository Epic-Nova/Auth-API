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

    public const int ASSIGNMENT_LIMIT = 262144;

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

    public function readAssignments(Server $server): array
    {
        $attachment = $this->attachments($server)->where('AttachedDataType', AttachableData::PACKAGE_INSTANCE_PINS)
            ->first(['AttachedData']);
        if ($attachment === null) {
            return ['revision' => 0, 'state' => ['version' => 1, 'assignments' => [], 'grace' => (object) [], 'descriptions' => (object) []]];
        }

        $raw = $attachment->AttachedData;
        abort_unless(is_string($raw) && strlen($raw) <= self::ASSIGNMENT_LIMIT, 503);
        $snapshot = json_decode($raw);
        abort_unless($snapshot instanceof stdClass && is_int($snapshot->revision ?? null) && $snapshot->revision > 0
            && ($snapshot->state ?? null) instanceof stdClass, 503);

        return ['revision' => $snapshot->revision, 'state' => $snapshot->state];
    }

    public function storeAssignments(Server $server, string $body): array
    {
        abort_if(strlen($body) > self::ASSIGNMENT_LIMIT, 413);
        try {
            $input = json_decode($body, false, 12, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            abort(422, 'Invalid package assignments.');
        }
        abort_unless($input instanceof stdClass && $this->exactKeys($input, ['expected_revision', 'state'])
            && is_int($input->expected_revision) && $input->expected_revision >= 0, 422);
        $this->validateAssignments($input->state);

        return DB::connection('AuthConnection')->transaction(function () use ($server, $input): array {
            abort_unless($server->authenticatable()->lockForUpdate()->first()?->getKey() === $server->getKey(), 403);
            $current = $this->readAssignments($server);
            abort_unless($current['revision'] === $input->expected_revision, 409, 'The package assignments changed.');
            $next = ['revision' => $current['revision'] + 1, 'state' => $input->state];
            $this->publish($server, AttachableData::PACKAGE_INSTANCE_PINS, $next, self::ASSIGNMENT_LIMIT);

            return $next;
        }, 3);
    }

    private function validateAssignments(mixed $state): void
    {
        abort_unless($state instanceof stdClass && $this->exactKeys($state, ['version', 'assignments', 'grace', 'descriptions'])
            && $state->version === 1 && is_array($state->assignments) && count($state->assignments) <= 2000
            && $state->grace instanceof stdClass && count(get_object_vars($state->grace)) <= 2000
            && $state->descriptions instanceof stdClass && count(get_object_vars($state->descriptions)) <= 2000, 422);

        $unique = [];
        $keys = ['service', 'environment', 'deployment', 'key', 'package', 'version', 'sha256'];
        foreach ($state->assignments as $pin) {
            abort_unless($pin instanceof stdClass, 422);
            $optional = array_intersect(['instance', 'retireAt'], array_keys(get_object_vars($pin)));
            abort_unless($this->exactKeys($pin, [...$keys, ...$optional]), 422);
            foreach (array_intersect(['instance', 'service', 'environment', 'deployment'], [...$keys, ...$optional]) as $field) {
                abort_unless(is_string($pin->$field) && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $pin->$field) === 1, 422);
            }
            abort_unless($this->assignmentKey($pin->key)
                && is_string($pin->package) && preg_match('/\A@?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?\z/', $pin->package) === 1 && strlen($pin->package) <= 180
                && is_string($pin->version) && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?\z/', $pin->version) === 1 && strlen($pin->version) <= 64
                && is_string($pin->sha256) && preg_match('/\A[a-f0-9]{64}\z/', $pin->sha256) === 1
                && (($pin->retireAt ?? null) === null || $this->validRetirementDate($pin->retireAt)), 422);
            $identifier = implode(':', [$pin->environment, $pin->deployment, $pin->service, $pin->instance ?? '', $pin->key]);
            abort_if(isset($unique[$identifier]), 422);
            $unique[$identifier] = true;
        }
        foreach ($state->grace as $key => $duration) {
            abort_unless($this->assignmentKey($key) && ($duration === null || is_int($duration) && $duration >= 0 && $duration <= 31536000), 422);
        }
        foreach ($state->descriptions as $key => $description) {
            abort_unless($this->assignmentKey($key) && is_string($description) && mb_strlen($description) <= 300
                && preg_match('/[\x00-\x1f\x7f]/', $description) === 0, 422);
        }
    }

    private function assignmentKey(mixed $key): bool
    {
        return is_string($key) && ! str_contains($key, '..') && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z/', $key) === 1;
    }

    private function validRetirementDate(mixed $value): bool
    {
        if (! is_string($value) || preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\z/', $value) !== 1) {
            return false;
        }
        $date = \DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s.v\Z', $value, new \DateTimeZone('UTC'));

        return $date !== false && $date->format('Y-m-d\TH:i:s.v\Z') === $value;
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
