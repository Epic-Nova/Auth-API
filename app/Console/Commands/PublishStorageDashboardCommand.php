<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Shard;
use App\Services\EndpointSchemaPublication;
use App\Services\ServerLoginService;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use JsonException;

final class PublishStorageDashboardCommand extends Command
{
    protected $signature = 'nova:publish-storage-dashboard {schema-file} {--dev-profile-key=}';

    protected $description = 'Publish Storage read-only actions on the registered Storage Server Application';

    public function handle(EndpointSchemaPublication $publication): int
    {
        try {
            $document = json_decode($this->read((string) $this->argument('schema-file'), 65536), true, 12, JSON_THROW_ON_ERROR);
            $devKey = $this->option('dev-profile-key');
            if (is_string($devKey)) {
                $this->registerDevProfile($devKey);
            }
            $publication->publishStorageDashboard($document);
        } catch (DomainException|JsonException $error) {
            $this->error($error->getMessage());

            return self::FAILURE;
        }

        $this->info('Storage dashboard schema published.');

        return self::SUCCESS;
    }

    private function read(string $file, int $limit): string
    {
        $data = is_file($file) && is_readable($file) ? file_get_contents($file, length: $limit + 1) : false;
        if (! is_string($data) || strlen($data) > $limit) {
            throw new DomainException('The configured Storage profile file is unavailable or exceeds its limit.');
        }

        return $data;
    }

    private function registerDevProfile(string $keyFile): void
    {
        $id = config('infrastructure.storage_catalog_application_uuid');
        $shardId = config('infrastructure.storage_catalog_shard');
        if (! app()->environment(['local', 'development', 'testing']) || config('infrastructure.dev_sandbox') !== 'development'
            || ! is_string($id) || ! Str::isUuid($id) || $id !== strtolower($id) || $id === config('infrastructure.auth_identity_uuid')
            || ! is_string($shardId) || preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shardId) !== 1
            || $shardId === config('infrastructure.auth_shard_identifier')) {
            throw new DomainException('Creating a Storage profile requires its dedicated identity in the development sandbox.');
        }

        $raw = trim($this->read($keyFile, 8192));
        $key = str_starts_with($raw, '-----BEGIN PUBLIC KEY-----') ? openssl_pkey_get_public($raw) : false;
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if (! is_array($details) || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048) {
            throw new DomainException('The Storage profile requires an RSA public key of at least 2048 bits.');
        }
        $publicKey = trim($details['key']);

        DB::connection('RestrictionsConnection')->transaction(function () use ($id, $shardId, $publicKey): void {
            $existing = Shard::query()->lockForUpdate()->find($shardId);
            $conflict = Shard::query()->where(function ($query) use ($id): void {
                $query->where('PublicRoutePrefix', 'storage')->orWhere('ServerAuthenticatableIdentifier', $id);
            })->where('ShardIdentifier', '!=', $shardId)->lockForUpdate()->first();
            if ($conflict !== null || ($existing !== null && ($existing->getKey() !== $shardId || ! $existing->bIsActive
                || ! $existing->bApplicationProgrammingInterface || $existing->publicRoutePrefix() !== 'storage'
                || $existing->ServerAuthenticatableIdentifier !== $id || trim($existing->ShardPublicKey) !== $publicKey))) {
                throw new DomainException('The Storage profile conflicts with an existing Shard.');
            }

            DB::connection('AuthConnection')->transaction(function () use ($existing, $id, $shardId, $publicKey): void {
                $identity = Authenticatable::withTrashed()->lockForUpdate()->find($id);
                if ($identity !== null && ($identity->getKey() !== $id || $identity->trashed() || $identity->AuthenticatableType !== 'Application')) {
                    throw new DomainException('The Storage profile conflicts with an existing identity.');
                }
                if ($identity === null) {
                    if ($existing !== null) {
                        throw new DomainException('The existing Storage profile lacks its registered identity.');
                    }
                    Authenticatable::create(['AuthenticatableIdentifier' => $id, 'AuthenticatableType' => 'Application']);
                }
                if ($existing === null) {
                    (new Shard)->forceFill([
                        'ShardIdentifier' => $shardId, 'ShardDescription' => 'Celestia Nova Storage API', 'ShardPublicKey' => $publicKey,
                        'ServerAuthenticatableIdentifier' => $id, 'PublicRoutePrefix' => 'storage',
                        'InfrastructureBootstrap' => ['service' => 'storage-api'], 'bEnableParentShardInheritance' => false,
                        'bApplicationProgrammingInterface' => true, 'bIsActive' => true,
                    ])->save();
                }
            });
        });
    }
}
