<?php

namespace App\Console\Commands;

use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\Shard;
use App\Services\ServerLoginService;
use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use JsonException;
use stdClass;
use Throwable;

class SetShardWorkloadPolicyCommand extends Command
{
    private const int POLICY_FILE_LIMIT = 16_384;

    protected $signature = 'nova:set-shard-workload-policy {shard : Exact registered Shard identifier} {policy-file : Path to a JSON access policy}';

    protected $description = 'Replace a bound Shard workload access policy while retaining its other bootstrap settings';

    public function handle(): int
    {
        $shardIdentifier = (string) $this->argument('shard');
        if (preg_match(ServerLoginService::SHARD_IDENTIFIER_PATTERN, $shardIdentifier) !== 1) {
            $this->error('Provide a valid Shard identifier.');

            return self::INVALID;
        }

        try {
            $policy = $this->readPolicy((string) $this->argument('policy-file'));
        } catch (JsonException|DomainException $exception) {
            $this->error($exception instanceof JsonException ? 'The policy file must contain valid JSON.' : $exception->getMessage());

            return self::INVALID;
        }

        try {
            DB::connection('RestrictionsConnection')->transaction(function () use ($shardIdentifier, $policy): void {
                $shard = Shard::query()->lockForUpdate()->find($shardIdentifier);
                if ($shard?->getKey() !== $shardIdentifier) {
                    throw new DomainException('Shard not found.');
                }

                $application = $shard->ServerAuthenticatableIdentifier;
                if (! is_string($application) || ! Authenticatable::query()->where('AuthenticatableType', 'Application')->whereKey($application)->exists()) {
                    throw new DomainException('The Shard requires a bound Application identity.');
                }

                $bootstrap = $shard->InfrastructureBootstrap ?? [];
                if (! is_array($bootstrap)) {
                    throw new DomainException('The Shard has invalid bootstrap settings.');
                }

                $bootstrap['access'] = $policy;
                $shard->forceFill(['InfrastructureBootstrap' => $bootstrap])->save();
            });
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The Shard workload access policy could not be saved.');

            return self::FAILURE;
        }

        $this->info('Shard workload access policy updated.');

        return self::SUCCESS;
    }

    /** @return array{gateway: list<string>, kvs: array{read: list<string>, write: list<string>}, storage?: array<string, list<string>>} */
    private function readPolicy(string $path): array
    {
        $content = is_file($path) ? @file_get_contents($path, length: self::POLICY_FILE_LIMIT + 1) : false;
        if ($content === false || strlen($content) > self::POLICY_FILE_LIMIT) {
            throw new DomainException('Provide a readable policy file up to 16 KiB.');
        }

        $document = json_decode($content, depth: 8, flags: JSON_THROW_ON_ERROR);
        if (! $document instanceof stdClass || array_diff(array_keys(get_object_vars($document)), ['gateway', 'kvs', 'storage']) !== []) {
            throw new DomainException('The policy must be an object with optional gateway, kvs and storage fields.');
        }

        $gateway = property_exists($document, 'gateway') ? $document->gateway : [];
        if (! is_array($gateway) || ! array_all($gateway, static fn (mixed $operation): bool => is_string($operation)
            && in_array('gateway.'.$operation, InfrastructureAccessRequest::CAPABILITIES, true))) {
            throw new DomainException('The gateway policy must list config.read or config.write.');
        }

        $kvs = property_exists($document, 'kvs') ? $document->kvs : new stdClass;
        if (! $kvs instanceof stdClass || array_diff(array_keys(get_object_vars($kvs)), ['read', 'write']) !== []) {
            throw new DomainException('The kvs policy must be an object with optional read and write fields.');
        }

        $policy = [
            'gateway' => array_values(array_unique($gateway)),
            'kvs' => [
                'read' => $this->readPrefixes($kvs, 'read'),
                'write' => $this->readPrefixes($kvs, 'write'),
            ],
        ];
        if (property_exists($document, 'storage')) {
            $policy['storage'] = $this->readStorageAccounts($document->storage);
        }

        return $policy;
    }

    /** @return array<string, list<string>> */
    private function readStorageAccounts(mixed $storage): array
    {
        $operations = array_map(static fn (string $capability): string => substr($capability, strlen('storage.')), InfrastructureAccessRequest::STORAGE_CAPABILITIES);
        if (! $storage instanceof stdClass || array_diff(array_keys(get_object_vars($storage)), $operations) !== []) {
            throw new DomainException('The storage policy must be an object containing supported storage operations.');
        }

        $policy = [];
        foreach (get_object_vars($storage) as $operation => $accounts) {
            if (! is_array($accounts) || ! array_is_list($accounts) || count($accounts) > 128
                || ! array_all($accounts, static fn (mixed $account): bool => is_string($account)
                    && Str::isUuid($account) && strtolower($account) === $account)) {
                throw new DomainException('Each storage operation must list up to 128 canonical Account UUIDs.');
            }
            $policy[$operation] = array_values(array_unique($accounts));
        }

        return $policy;
    }

    /** @return list<string> */
    private function readPrefixes(stdClass $kvs, string $operation): array
    {
        $prefixes = property_exists($kvs, $operation) ? $kvs->{$operation} : [];
        if (! is_array($prefixes) || ! array_all($prefixes, static fn (mixed $prefix): bool => is_string($prefix)
            && strlen($prefix) < 128 && preg_match('/\A[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*\.\z/', $prefix) === 1)) {
            throw new DomainException('KVS read and write policies must list namespace prefixes ending in a dot.');
        }

        return array_values(array_unique($prefixes));
    }
}
