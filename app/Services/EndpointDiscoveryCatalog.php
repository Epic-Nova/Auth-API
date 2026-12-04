<?php

namespace App\Services;

use App\Models\Authentication\AttachableData;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;

final class EndpointDiscoveryCatalog
{
    public const string CATEGORY = 'ApiEndpointDiscovery';

    private const array BINDINGS = [
        'server-login.issue' => ['method' => 'POST', 'path' => '/api/v1/server-login', 'authentication' => 'none'],
        'server-login.profile' => ['method' => 'GET', 'path' => '/api/v1/server-login/profile/{shard}', 'authentication' => 'required'],
        'shards.list' => ['method' => 'GET', 'path' => '/api/v1/shards/list', 'authentication' => 'none'],
        'shards.show' => ['method' => 'GET', 'path' => '/api/v1/shards/{id}', 'authentication' => 'none'],
    ];

    public function __construct(private EndpointSchemaPublication $publication) {}

    /** @return list<array<string, mixed>> */
    public function endpoints(?string $operation = null, bool $authenticated = false, bool $allowCompatibility = true): array
    {
        if ($operation !== null && ($indexed = $this->publication->indexedContract(operation: $operation)) !== null) {
            $contract = $indexed['contract'];
            if ($contract !== (EndpointSchemaManifest::contracts()[$operation] ?? null) || (! $authenticated && ! $contract['public'])) {
                return [];
            }

            return [$this->externalContract($operation, $contract, $indexed["route_prefix"])];
        }
        $schema = $this->publication->publishedSchema(loadContracts: $operation === null);
        if ($schema === null) {
            return $allowCompatibility ? $this->compatibilityEndpoints($operation) : [];
        }

        $contracts = $schema['operations'] ?? [];
        $prefix = $schema['route_prefix'] ?? null;
        $endpoints = [];
        foreach (EndpointSchemaManifest::contracts() as $id => $approved) {
            if (($operation !== null && $operation !== $id) || (! $authenticated && ! $approved['public'])) {
                continue;
            }
            $published = $contracts[$id] ?? null;
            if ($published !== $approved) {
                continue;
            }

            unset($published['public']);
            if ($prefix !== null) {
                $published['path'] = '/api/'.$prefix.substr($published['path'], strlen('/api'));
            }

            $endpoints[] = ['operation' => $id] + $published;
        }

        return $endpoints;
    }

    /** @return array<string, mixed>|null */
    public function boundContract(string $operation): ?array
    {
        $approved = EndpointSchemaManifest::contracts()[$operation] ?? null;
        if ($approved === null) {
            return null;
        }

        $indexed = $this->publication->indexedContract(operation: $operation);
        if ($indexed !== null) {
            return $indexed['route_prefix'] !== null && $indexed['contract'] === $approved ? $approved : null;
        }
        $schema = $this->publication->publishedSchema(loadContracts: $operation === null);

        return ($schema['route_prefix'] ?? null) !== null && ($schema['operations'][$operation] ?? null) === $approved
            ? $approved
            : null;
    }

    public function routeContract(string $method, string $route): ?array
    {
        $entry = $this->publication->indexedContract(method: $method, path: $route);
        if (($entry['route_prefix'] ?? null) !== 'auth' || $entry['contract'] !== (EndpointSchemaManifest::contracts()[$entry['operation']] ?? null)) {
            return null;
        }

        return $entry;
    }

    public function externalContract(string $operation, array $contract, ?string $prefix = 'auth'): array
    {
        unset($contract['public']);
        if ($prefix !== null) {
            $contract['path'] = '/api/'.$prefix.substr($contract['path'], strlen('/api'));
        }

        return ['operation' => $operation] + $contract;
    }

    /** @return list<array<string, mixed>> */
    private function compatibilityEndpoints(?string $operation): array
    {
        $bindings = $operation === null ? self::BINDINGS : array_intersect_key(self::BINDINGS, [$operation => true]);
        if ($bindings === []) {
            return [];
        }

        $names = array_map(fn (string $id): string => AttachableData::ENDPOINT_DISCOVERY_PREFIX.$id, array_keys($bindings));
        $definitions = AttachableData::query()
            ->whereIn('AttachableDataName', $names)
            ->where('AttachableDataCategory', self::CATEGORY)
            ->where('AccessType', 'NoAccess')
            ->whereNotNull('EndpointDiscoveryMetadata')
            ->orderBy('AttachableDataName')
            ->get(['AttachableDataName', 'EndpointDiscoveryMetadata']);

        $endpoints = [];
        foreach ($definitions as $definition) {
            $name = $definition->getKey();
            if (! in_array($name, $names, true)) {
                continue;
            }

            $id = substr($name, strlen(AttachableData::ENDPOINT_DISCOVERY_PREFIX));
            $binding = $bindings[$id];
            $metadata = $this->validatedMetadata($definition->EndpointDiscoveryMetadata, $binding['path']);
            if ($metadata !== null) {
                $endpoints[] = ['operation' => $id] + $binding + $metadata;
            }
        }

        return $endpoints;
    }

    /** @return array<string, mixed>|null */
    private function validatedMetadata(mixed $metadata, string $path): ?array
    {
        if (! is_string($metadata) || strlen($metadata) > 16384) {
            return null;
        }

        $decoded = json_decode($metadata, associative: true, depth: 8);
        if (! is_array($decoded)) {
            return null;
        }

        $type = Rule::in(['string', 'integer', 'number', 'boolean', 'array', 'object']);
        $name = ['required', 'string', 'max:64', 'regex:/\A[A-Za-z][A-Za-z0-9_]*\z/'];
        $description = ['required', 'string', 'max:240', 'regex:/\A[^\p{C}]+\z/u'];
        $validator = Validator::make(['metadata' => $decoded], [
            'metadata' => ['required', 'array:description,required,optional,returns'],
            'metadata.description' => $description,
            'metadata.required' => ['present', 'array', 'list', 'max:24'],
            'metadata.optional' => ['present', 'array', 'list', 'max:24'],
            'metadata.returns' => ['required', 'array:type,content_type,fields'],
            'metadata.returns.type' => ['required', $type],
            'metadata.returns.content_type' => ['required', Rule::in(['application/json', 'application/jose'])],
            'metadata.returns.fields' => ['sometimes', 'array', 'list', 'max:24'],
            'metadata.returns.fields.*' => ['required', 'array:name,type,description'],
            'metadata.returns.fields.*.name' => $name,
            'metadata.returns.fields.*.type' => ['required', $type],
            'metadata.returns.fields.*.description' => $description,
        ] + $this->parameterRules('required', $name, $description, $type)
            + $this->parameterRules('optional', $name, $description, $type));
        if ($validator->fails()) {
            return null;
        }

        $metadata = $validator->validated()['metadata'];
        preg_match_all('/\{([A-Za-z][A-Za-z0-9_]*)\}/', $path, $placeholders);
        $pathParameters = array_column(array_filter($metadata['required'], fn (array $field): bool => $field['location'] === 'path'), 'name');
        $parameters = [...$metadata['required'], ...$metadata['optional']];
        $identifiers = array_map(fn (array $field): string => $field['location'].':'.$field['name'], $parameters);
        if ($pathParameters !== $placeholders[1] || count(array_unique($identifiers)) !== count($identifiers)
            || in_array('path', array_column($metadata['optional'], 'location'), true)) {
            return null;
        }

        return $metadata;
    }

    /** @return array<string, array<int, mixed>> */
    private function parameterRules(string $key, array $name, array $description, mixed $type): array
    {
        $prefix = 'metadata.'.$key.'.*';

        return [
            $prefix => ['required', 'array:name,type,location,description'],
            $prefix.'.name' => $name,
            $prefix.'.type' => ['required', $type],
            $prefix.'.location' => ['required', Rule::in(['path', 'query', 'body'])],
            $prefix.'.description' => $description,
        ];
    }
}
