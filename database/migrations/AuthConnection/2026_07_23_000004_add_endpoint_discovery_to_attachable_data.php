<?php

use App\Models\Authentication\AttachableData;
use App\Services\EndpointDiscoveryCatalog;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $definitions = $this->definitions();
        $connection = DB::connection($this->getConnection());
        $schema = Schema::connection($this->getConnection());
        if (! $schema->hasColumn('AttachableData', 'EndpointDiscoveryMetadata')) {
            if ($connection->table('AttachableData')->whereIn('AttachableDataName', $this->names())->exists()) {
                throw new RuntimeException('An existing AttachableData name conflicts with the reserved discovery catalog.');
            }

            $schema->table('AttachableData', function (Blueprint $table): void {
                $table->json('EndpointDiscoveryMetadata')->nullable();
            });
        }

        $connection->transaction(function () use ($connection, $definitions): void {
            foreach ($definitions as $operation => $metadata) {
                $name = AttachableData::ENDPOINT_DISCOVERY_PREFIX.$operation;
                $existing = $connection->table('AttachableData')->where('AttachableDataName', $name)->lockForUpdate()->first();
                if ($existing === null) {
                    $connection->table('AttachableData')->insert([
                        'AttachableDataName' => $name,
                        'AttachableDataCategory' => EndpointDiscoveryCatalog::CATEGORY,
                        'AttachableForType' => 'Server',
                        'AccessType' => 'NoAccess',
                        'EndpointDiscoveryMetadata' => json_encode($metadata, JSON_THROW_ON_ERROR),
                    ]);
                } elseif ($existing->AttachableDataName !== $name
                    || $existing->AttachableDataCategory !== EndpointDiscoveryCatalog::CATEGORY
                    || $existing->AccessType !== 'NoAccess'
                    || $existing->EndpointDiscoveryMetadata === null) {
                    throw new RuntimeException('An existing AttachableData name conflicts with the reserved discovery catalog.');
                }
            }
        });
    }

    public function down(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')
            ->whereIn('AttachableDataName', $this->names())
            ->where('AttachableDataCategory', EndpointDiscoveryCatalog::CATEGORY)
            ->whereNotNull('EndpointDiscoveryMetadata')
            ->delete();

        Schema::connection($this->getConnection())->table('AttachableData', function (Blueprint $table): void {
            $table->dropColumn('EndpointDiscoveryMetadata');
        });
    }

    /** @return list<string> */
    private function names(): array
    {
        return array_map(fn (string $id): string => AttachableData::ENDPOINT_DISCOVERY_PREFIX.$id, array_keys($this->definitions()));
    }

    /** @return array<string, array<string, mixed>> */
    private function definitions(): array
    {
        return [
            'server-login.issue' => [
                'description' => 'Issue a compact encrypted workload credential to a verified server instance.',
                'required' => [
                    ['name' => 'application_id', 'type' => 'string', 'location' => 'body', 'description' => 'Identifier of the registered server Shard.'],
                    ['name' => 'instance_id', 'type' => 'string', 'location' => 'body', 'description' => 'Identifier of the current deployment lifetime.'],
                ],
                'optional' => [],
                'returns' => ['type' => 'string', 'content_type' => 'application/jose'],
            ],
            'server-login.profile' => [
                'description' => 'Read the infrastructure profile of the authenticated workload Shard.',
                'required' => [
                    ['name' => 'shard', 'type' => 'string', 'location' => 'path', 'description' => 'Identifier of the workload own Shard.'],
                ],
                'optional' => [],
                'returns' => [
                    'type' => 'object', 'content_type' => 'application/json',
                    'fields' => [
                        ['name' => 'shard_id', 'type' => 'string', 'description' => 'Identifier of the verified Shard.'],
                        ['name' => 'vpn_memberships', 'type' => 'array', 'description' => 'Configured VPN identifiers.'],
                        ['name' => 'package_registry', 'type' => 'string', 'description' => 'Package registry locator when configured.'],
                        ['name' => 'scaling', 'type' => 'object', 'description' => 'Configured scaling policy.'],
                        ['name' => 'bootstrap', 'type' => 'object', 'description' => 'Configured bootstrap parameters.'],
                    ],
                ],
            ],
            'shards.list' => [
                'description' => 'List public Shard profiles in identifier order.',
                'required' => [],
                'optional' => [],
                'returns' => [
                    'type' => 'object', 'content_type' => 'application/json',
                    'fields' => [
                        ['name' => 'status', 'type' => 'string', 'description' => 'Request status.'],
                        ['name' => 'shards', 'type' => 'array', 'description' => 'Public Shard profiles.'],
                    ],
                ],
            ],
            'shards.show' => [
                'description' => 'Read the public profile of a Shard by identifier.',
                'required' => [
                    ['name' => 'id', 'type' => 'string', 'location' => 'path', 'description' => 'Public Shard identifier.'],
                ],
                'optional' => [],
                'returns' => [
                    'type' => 'object', 'content_type' => 'application/json',
                    'fields' => [
                        ['name' => 'status', 'type' => 'string', 'description' => 'Request status.'],
                        ['name' => 'shard', 'type' => 'object', 'description' => 'Public Shard profile.'],
                    ],
                ],
            ],
        ];
    }
};
