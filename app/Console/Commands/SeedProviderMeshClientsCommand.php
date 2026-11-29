<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\ProviderMeshPrincipal;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use RuntimeException;

final class SeedProviderMeshClientsCommand extends Command
{
    private const int ACCESS_TTL = 600;

    protected $signature = 'infra:seed-provider-mesh-clients';

    protected $description = 'Provision independent local Provider Mesh reader and writer OAuth clients';

    public function handle(): int
    {
        $reader = ProviderMeshPrincipal::credential('INFRA_PROVIDER_MESH_READER_ID_FILE');
        $writer = ProviderMeshPrincipal::credential('INFRA_PROVIDER_MESH_WRITER_ID_FILE');
        if (! Str::isUuid($reader) || ! Str::isUuid($writer) || $reader === $writer) {
            $this->error('The Provider Mesh client identifiers are unavailable or invalid.');

            return self::FAILURE;
        }

        try {
            DB::connection('AuthConnection')->transaction(function () use ($reader, $writer): void {
                $this->seed($reader, 'READER', 'mesh.registry.read');
                $this->seed($writer, 'WRITER', 'mesh.registry.write');
            });
        } catch (RuntimeException) {
            $this->error('The Provider Mesh clients could not be provisioned.');

            return self::FAILURE;
        }

        $this->info('The dedicated Provider Mesh clients are ready.');

        return self::SUCCESS;
    }

    private function seed(string $id, string $role, string $scope): void
    {
        $secret = ProviderMeshPrincipal::credential('INFRA_PROVIDER_MESH_'.$role.'_SECRET_FILE');
        if (preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $secret) !== 1) {
            throw new RuntimeException('Invalid Provider Mesh credential.');
        }

        $name = 'InfrastructureBoot Provider Mesh '.$role;
        $client = OAuthClient::query()->whereKey($id)->lockForUpdate()->first();
        $identity = Authenticatable::query()->whereKey($id)->lockForUpdate()->first();
        if ($client !== null) {
            if ($identity?->AuthenticatableType !== 'Application' || ! $client->IsActive || $client->ClientName !== $name
                || $identity->getKey() !== $id || $client->getKey() !== $id || $client->ApplicationIdentity !== null
                || (int) $client->AccessTokenTtlSeconds !== self::ACCESS_TTL
                || $client->AllowedScopes !== [$scope] || $client->AllowedAudiences !== ['celestianova']
                || ! Hash::check($secret, $client->ClientSecretHash)) {
                throw new RuntimeException('The Provider Mesh registration conflicts with an existing client.');
            }

            return;
        }
        if ($identity !== null || OAuthClient::query()->where('ClientName', $name)->exists()) {
            throw new RuntimeException('The Provider Mesh client identifier is already registered.');
        }

        Authenticatable::query()->create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Application']);
        OAuthClient::query()->create([
            'OAuthClientIdentifier' => $id,
            'ApplicationIdentity' => null,
            'ClientName' => $name,
            'ClientSecretHash' => Hash::make($secret),
            'AllowedScopes' => [$scope],
            'AllowedAudiences' => ['celestianova'],
            'AccessTokenTtlSeconds' => self::ACCESS_TTL,
            'IsActive' => true,
        ]);
    }
}
