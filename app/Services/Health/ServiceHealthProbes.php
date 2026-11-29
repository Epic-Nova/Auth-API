<?php

namespace App\Services\Health;

use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Http;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Symfony\Component\Process\Process;

final class ServiceHealthProbes
{
    public const string MAIL_QUEUE = 'auth-mail';

    public const string WORKER_KEY = 'auth-api:health:auth-mail-worker';

    public function __construct(
        private HealthDatabase $database,
        private BoundedHealthCache $cache,
        private ProviderVerificationClient $provider,
    ) {}

    public function probe(string $component, int $budgetMs): array
    {
        return match ($component) {
            'runtime' => $this->result(Http::connectTimeout(1)->timeout(2)->withoutRedirecting()
                ->head('http://127.0.0.1:8080/api/v1/authentication/bootstrap')->ok()),
            'auth_database' => $this->database('AuthConnection', 'Accounts'),
            'restrictions_database' => $this->database('RestrictionsConnection', 'Shards'),
            'application_database' => $this->database((string) config('database.default')),
            'redis' => $this->result($this->cache->ping()),
            'signing' => $this->signing(),
            'password_provider' => $this->result($this->provider->verifyCredential(
                ProviderVerificationClient::PASSWORD, null, ['password' => 'synthetic readiness check'],
            ) === ['verified' => false, 'replacement_document' => null]),
            'mail_transport' => $this->mailTransport($budgetMs),
            'mail_queue' => $this->mailQueue(),
            'mail_worker' => $this->mailWorker(),
            'supervisor' => $this->supervisor(),
        };
    }

    private function result(?bool $healthy, array $measurements = []): array
    {
        return [
            'status' => match ($healthy) {
                true => 'healthy',
                false => 'unhealthy',
                null => 'unknown',
            },
            'measurements' => $measurements,
        ];
    }

    private function database(string $name, ?string $table = null): array
    {
        $this->database->run($name, fn (Connection $connection) => $table === null
            ? $connection->selectOne('SELECT 1')
            : $connection->table($table)->limit(1)->exists());

        return $this->result(true);
    }

    private function signing(): array
    {
        $key = new JWK(config('auth.jwk'));
        $algorithms = new AlgorithmManager([new PS512]);
        $signed = (new JWSBuilder($algorithms))->create()->withPayload('{"health_probe":true}')
            ->addSignature($key, ['alg' => 'PS512'])->build();

        return $this->result((new JWSVerifier($algorithms))->verifyWithKey($signed, $key->toPublic(), 0));
    }

    private function mailTransport(int $budgetMs): array
    {
        if (! config('authentication-providers.password_recovery.enabled') || config('mail.default') !== 'smtp' || $budgetMs < 3300) {
            return $this->result(null);
        }

        $probe = new Process([PHP_BINARY, 'artisan', 'service-health:smtp-probe', '--no-interaction'], base_path());
        $probe->setTimeout(3);
        $probe->run();

        return $this->result($probe->isSuccessful());
    }

    private function mailQueue(): array
    {
        if (! config('authentication-providers.password_recovery.enabled') || config('queue.default') !== 'redis') {
            return $this->result(null);
        }

        $counts = $this->cache->mailQueueCounts();

        return ['status' => $counts['pending_jobs'] > 10 ? 'degraded' : 'healthy', 'measurements' => $counts];
    }

    private function mailWorker(): array
    {
        if (! config('authentication-providers.password_recovery.enabled')) {
            return $this->result(null);
        }

        $heartbeat = $this->cache->get(self::WORKER_KEY);
        if (! is_int($heartbeat['observed_at'] ?? null)) {
            return $this->result(false);
        }
        $age = time() - $heartbeat['observed_at'];

        return $this->result($age >= 0 && $age <= 40, $age >= 0 ? ['heartbeat_age_seconds' => $age] : []);
    }

    private function supervisor(): array
    {
        $pid = trim(@file_get_contents('/tmp/auth-supervisord.pid', length: 16) ?: '');
        if (! ctype_digit($pid) || (int) $pid < 2) {
            return $this->result(null);
        }
        $command = @file_get_contents('/proc/'.$pid.'/cmdline', length: 512);

        return $this->result(is_string($command) && str_contains($command, '/etc/auth-supervisord.conf'."\0"));
    }
}
