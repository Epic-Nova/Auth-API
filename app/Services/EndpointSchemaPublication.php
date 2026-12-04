<?php

namespace App\Services;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\Server;
use DomainException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class EndpointSchemaPublication
{
    private const int LIMIT = 262144;

    /** @return array{route_prefix: string|null, operations: array<string, array<string, mixed>>, dashboard?: array}|array{}|null */
    public function publishedSchema(bool $loadContracts = true): ?array
    {
        return DB::connection('AuthConnection')->transaction(fn () => $this->readPublication($this->configuredServer(), loadContracts: $loadContracts));
    }

    public function indexedContract(?string $operation = null, ?string $method = null, ?string $path = null): ?array
    {
        return DB::connection('AuthConnection')->transaction(function () use ($operation, $method, $path): ?array {
            $server = $this->configuredServer();
            if ($server === null) {
                return null;
            }
            $schema = $this->readPublication($server, loadContracts: false);
            if (! isset($schema['generation'])) {
                return null;
            }
            $query = DB::connection('AuthConnection')->table('PublishedAuthContracts')
                ->where('ApplicationIdentifier', $server->getKey())->where('Generation', $schema['generation']);
            $row = $operation !== null
                ? $query->where('Operation', $operation)->first()
                : $query->where('RouteHash', hash('sha256', $method.' '.$path))->first();
            if ($row === null) {
                return null;
            }
            $contract = json_decode($row->Contract, true, 12);

            return is_array($contract) ? ['operation' => $row->Operation, 'contract' => $contract, 'route_prefix' => $schema['route_prefix']] : null;
        });
    }

    public function cdnDashboard(): ?array
    {
        $publication = $this->readPublication($this->cdnServer(), DashboardSchemaPublication::CDN_OPERATIONS);

        return isset($publication['dashboard']) ? [
            'dashboard' => $publication['dashboard'],
            'operations' => array_values(DashboardSchemaPublication::cdnContracts($publication['operations'])),
        ] : null;
    }

    public function storageDashboard(): ?array
    {
        $publication = $this->readPublication($this->storageServer(), DashboardSchemaPublication::STORAGE_OPERATIONS);
        $contracts = DashboardSchemaPublication::storageContracts($publication['operations'] ?? null);

        return isset($publication['dashboard']) && $contracts !== []
            ? ['dashboard' => $publication['dashboard'], 'operations' => array_values($contracts)] : null;
    }

    public function publishStorageDashboard(mixed $document): void
    {
        $contracts = DashboardSchemaPublication::storageContracts(is_array($document) ? ($document['operations'] ?? null) : null);
        $schema = is_array($document) ? ($document['dashboard'] ?? null) : null;
        $dashboard = DashboardSchemaPublication::project($schema, array_keys($contracts));
        if ($contracts === [] || $dashboard === null || $dashboard != $schema) {
            throw new DomainException('The Storage dashboard document contains an unsupported operation or projection.');
        }

        DB::connection('RestrictionsConnection')->transaction(function () use ($dashboard, $contracts): void {
            $server = $this->storageServer(lock: true);
            if ($server === null) {
                throw new DomainException('The configured Storage Shard requires its registered active Server Application.');
            }

            DB::connection('AuthConnection')->transaction(function () use ($server, $dashboard, $contracts): void {
                if ($server->authenticatable()->lockForUpdate()->first()?->getKey() !== $server->getKey()) {
                    throw new DomainException('The registered Storage Server Application is unavailable.');
                }
                $this->lockDefinition();
                $this->write($server, 'storage', $contracts, $dashboard);
            });
        });
    }

    public function publishCdnDashboard(mixed $document): void
    {
        $schema = is_array($document) && isset($document['dashboard']) ? $document['dashboard'] : $document;
        $dashboard = DashboardSchemaPublication::project($schema, DashboardSchemaPublication::CDN_OPERATIONS);
        $contracts = is_array($document) && array_key_exists('operations', $document)
            ? DashboardSchemaPublication::cdnContracts($document['operations'])
            : null;
        if ($dashboard === null || $dashboard != $schema || $contracts === []) {
            throw new DomainException('The CDN dashboard document has an invalid projection or an unrecognized action.');
        }

        DB::connection('RestrictionsConnection')->transaction(function () use ($dashboard, $contracts): void {
            $server = $this->cdnServer(lock: true);
            if ($server === null) {
                throw new DomainException('An active CDN API Shard with a registered Server Application is required.');
            }

            DB::connection('AuthConnection')->transaction(function () use ($server, $dashboard, $contracts): void {
                if ($server->authenticatable()->lockForUpdate()->first()?->getKey() !== $server->getKey()) {
                    throw new DomainException('The CDN Shard is not bound to an active Server Application.');
                }
                $this->lockDefinition();
                $existing = $this->readPublication($server, DashboardSchemaPublication::CDN_OPERATIONS);
                if ($existing === []) {
                    throw new DomainException('The existing CDN publication has an invalid binding.');
                }
                $this->write($server, $server->publicRoutePrefix(), $contracts ?? $existing['operations'] ?? [], $dashboard);
            });
        });
    }

    private function readPublication(?Server $server, ?array $actions = null, bool $loadContracts = true): ?array
    {
        if ($server === null || ! $server->authenticatable()->exists()) {
            return null;
        }

        $prefix = $server->publicRoutePrefix();
        if ($server->PublicRoutePrefix !== null && $prefix === null) {
            return [];
        }

        $attachment = $server->endpointSchema()->where('bIsPrimary', true)
            ->whereHas('attachableData', fn (Builder $definition) => $definition
                ->where('AttachableDataCategory', EndpointDiscoveryCatalog::CATEGORY)
                ->where('AccessType', 'NoAccess')
                ->where('AttachableForType', AttachmentTarget::Server->value))
            ->first(['AttachedData']);
        if ($attachment === null) {
            return $actions !== null || $prefix === null ? null : [];
        }

        $value = $attachment->AttachedData;
        $publication = is_string($value) && strlen($value) <= self::LIMIT ? json_decode($value, true, 12) : null;
        if (! is_array($publication) || ! in_array($publication['schema_version'] ?? null, [1, 2], true)
            || ($publication['application_id'] ?? null) !== $server->getKey()
            || ($publication['shard_id'] ?? null) !== $server->ShardIdentifier
            || ($publication['route_prefix'] ?? null) !== $prefix
            || ($publication['schema_version'] === 1 && ! is_array($publication['operations'] ?? null))) {
            return [];
        }

        $operations = $publication['operations'] ?? [];
        $result = ['route_prefix' => $prefix];
        if ($publication['schema_version'] === 2) {
            $generation = $publication['generation'] ?? null;
            if (! is_string($generation) || ! Str::isUuid($generation) || $actions !== null) {
                return [];
            }
            $result['generation'] = $generation;
            if (! $loadContracts) {
                return $result;
            }
            $operations = DB::connection('AuthConnection')->table('PublishedAuthContracts')
                ->where('ApplicationIdentifier', $server->getKey())->where('Generation', $generation)
                ->pluck('Contract', 'Operation')->map(fn (string $value) => json_decode($value, true, 12))->all();
        }
        $result['operations'] = $operations;
        $dashboard = DashboardSchemaPublication::project($publication['dashboard'] ?? null, $actions ?? array_keys($operations));
        if ($dashboard !== null) {
            $result['dashboard'] = $dashboard;
        }

        return $result;
    }

    public function publish(Router $router): int
    {
        $definitions = EndpointSchemaManifest::contracts();
        $routes = [];
        foreach ($router->getRoutes() as $route) {
            foreach ($route->methods() as $method) {
                $routes[$method.' /'.$route->uri()] = true;
            }
        }
        foreach ($definitions as $definition) {
            if (! str_starts_with($definition['path'], '/api/v1/') || ! isset($routes[$definition['method'].' '.$definition['path']])) {
                throw new DomainException('An endpoint schema is missing a registered route.');
            }
        }

        return DB::connection('RestrictionsConnection')->transaction(function () use ($definitions): int {
            $server = $this->configuredServer(lock: true);
            if ($server === null) {
                throw new DomainException('A configured active Auth API Shard and matching Application binding are required.');
            }

            $prefix = $server->publicRoutePrefix();
            if ($server->PublicRoutePrefix !== null && $prefix === null) {
                throw new DomainException('The Auth API Shard has an invalid public route prefix.');
            }

            return DB::connection('AuthConnection')->transaction(function () use ($server, $definitions, $prefix): int {
                if ($server->authenticatable()->lockForUpdate()->first()?->getKey() !== $server->getKey()) {
                    throw new DomainException('The configured Auth API identity is not an active Application.');
                }
                $this->lockDefinition();
                $this->writeIndexed($server, $prefix, $definitions,
                    DashboardSchemaPublication::project(DashboardSchemaPublication::auth(), array_keys($definitions)));

                return count($definitions);
            });
        });
    }

    private function lockDefinition(): void
    {
        $definition = AttachableData::query()->lockForUpdate()->find(AttachableData::APPLICATION_ENDPOINT_SCHEMA);
        if ($definition === null || $definition->getKey() !== AttachableData::APPLICATION_ENDPOINT_SCHEMA
            || $definition->AttachableDataCategory !== EndpointDiscoveryCatalog::CATEGORY
            || $definition->AccessType !== 'NoAccess' || $definition->AttachableForType !== AttachmentTarget::Server->value) {
            throw new DomainException('The reserved application endpoint schema definition is missing or invalid.');
        }
    }

    private function writeIndexed(Server $server, ?string $prefix, array $operations, ?array $dashboard): void
    {
        $generation = (string) Str::uuid();
        $table = DB::connection('AuthConnection')->table('PublishedAuthContracts');
        $table->where('ApplicationIdentifier', $server->getKey())->delete();
        foreach (array_chunk($operations, 50, preserve_keys: true) as $contracts) {
            $rows = [];
            foreach ($contracts as $operation => $contract) {
                $rows[] = [
                    'ApplicationIdentifier' => $server->getKey(), 'Generation' => $generation,
                    'Operation' => $operation, 'RouteHash' => hash('sha256', $contract['method'].' '.$contract['path']),
                    'Contract' => json_encode($contract, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
                ];
            }
            $table->insert($rows);
        }
        $this->write($server, $prefix, [], $dashboard, $generation);
    }

    private function write(Server $server, ?string $prefix, array $operations, ?array $dashboard, ?string $generation = null): void
    {
        $payload = json_encode([
            'schema_version' => $generation === null ? 1 : 2,
            'generation' => $generation,
            'application_id' => $server->getKey(),
            'shard_id' => $server->ShardIdentifier,
            'route_prefix' => $prefix,
            'operations' => $operations,
            'dashboard' => $dashboard,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        if (strlen($payload) > self::LIMIT || count($operations) > 256) {
            throw new DomainException('The application endpoint schema exceeds its publication limit.');
        }

        $server->endpointSchema()->updateOrCreate([
            'AttachedOn' => AttachmentTarget::Server->value,
            'AttachedDataType' => AttachableData::APPLICATION_ENDPOINT_SCHEMA,
        ], ['AttachedData' => $payload, 'bIsPrimary' => true]);
    }

    private function cdnServer(bool $lock = false): ?Server
    {
        $server = Server::query()->where('PublicRoutePrefix', 'cdn')->where('bIsActive', true)
            ->where('bApplicationProgrammingInterface', true)
            ->when($lock, fn (Builder $query) => $query->lockForUpdate())->first();

        return $server?->publicRoutePrefix() === 'cdn'
            && $server->getKey() !== config('infrastructure.auth_identity_uuid') ? $server : null;
    }

    private function storageServer(bool $lock = false): ?Server
    {
        $id = config('infrastructure.storage_catalog_application_uuid');
        $shard = config('infrastructure.storage_catalog_shard');
        if (! is_string($id) || ! Str::isUuid($id) || $id !== strtolower($id) || $id === config('infrastructure.auth_identity_uuid')
            || ! is_string($shard) || preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shard) !== 1) {
            return null;
        }

        $server = Server::query()->whereKey($id)->where('ShardIdentifier', $shard)->where('PublicRoutePrefix', 'storage')
            ->where('bIsActive', true)->where('bApplicationProgrammingInterface', true)
            ->when($lock, fn (Builder $query) => $query->lockForUpdate())->first();

        return $server?->getKey() === $id && $server->ShardIdentifier === $shard ? $server : null;
    }

    public function configuredServer(bool $lock = false): ?Server
    {
        $id = config('infrastructure.auth_identity_uuid');
        $shard = config('infrastructure.auth_shard_identifier');
        if (! is_string($id) || ! Str::isUuid($id)
            || ! is_string($shard) || preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shard) !== 1) {
            return null;
        }
        $id = strtolower($id);
        $server = Server::query()->whereKey($id)->where('ShardIdentifier', $shard)
            ->where('bIsActive', true)->where('bApplicationProgrammingInterface', true)
            ->when($lock, fn (Builder $query) => $query->lockForUpdate())->first();

        return $server?->getKey() === $id && $server->ShardIdentifier === $shard ? $server : null;
    }
}
