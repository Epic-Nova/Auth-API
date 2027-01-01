<?php

namespace App\Services\Authentication;

use RuntimeException;
use SensitiveParameter;

class RegistrationProvider
{
    public const ID = 'com.epicnova.authentication_provider.registration_code';

    private const SHA256 = 'f46e82d7048012e8fa766233a08cb16c39fc71ecaef9c13c3e64b227021011b1';

    public function installed(): bool
    {
        $package = config('infrastructure.registration_provider');

        return is_string($package) && str_starts_with($package, '/') && is_file($package)
            && ! is_link($package) && hash_file('sha256', $package) === self::SHA256
            && function_exists('proc_open') && is_executable(config('infrastructure.registration_php', PHP_BINDIR.'/php'));
    }

    public function issue(string $binding): array
    {
        $reply = $this->request('registration.issue', ['binding' => $binding]);
        if (! is_string($reply['code'] ?? null) || ! preg_match('/\A[0-9]{10}\z/', $reply['code'])
            || ! is_int($reply['attempts'] ?? null) || $reply['attempts'] < 1 || $reply['attempts'] > 5
            || ! is_int($reply['expires_at'] ?? null) || $reply['expires_at'] <= time() || $reply['expires_at'] > time() + 1800
            || ! is_string($reply['replacement_document'] ?? null) || strlen($reply['replacement_document']) > 1024) {
            throw new RuntimeException('Invalid activation provider response.');
        }

        return $reply;
    }

    public function verify(string $binding, #[SensitiveParameter] string $document, #[SensitiveParameter] string $code): bool
    {
        $reply = $this->request('credential.verify', [
            'contract_version' => 'credential.v1', 'credential_document' => $document, 'binding' => $binding, 'code' => $code,
        ]);
        if (! is_bool($reply['verified'] ?? null)) {
            throw new RuntimeException('Invalid activation provider decision.');
        }

        return $reply['verified'];
    }

    private function request(string $action, #[SensitiveParameter] array $fields): array
    {
        if (! $this->installed()) {
            throw new RuntimeException('Registration provider unavailable.');
        }

        // Private one-shot provider. No shell, inherited service secrets or credentials in arguments.
        $packet = json_encode(['provider_id' => self::ID, 'action' => $action, 'fields' => $fields], JSON_THROW_ON_ERROR);
        $proc = proc_open([config('infrastructure.registration_php', PHP_BINDIR.'/php'), '-n', config('infrastructure.registration_provider')],
            [['pipe', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipes, '/', []);
        if (! is_resource($proc)) {
            throw new RuntimeException('Registration provider unavailable.');
        }
        try {
            $written = fwrite($pipes[0], $packet);
            fclose($pipes[0]);
            stream_set_blocking($pipes[1], false);
            $read = [$pipes[1]];
            $write = $except = null;
            if ($written !== strlen($packet) || stream_select($read, $write, $except, 5) !== 1) {
                proc_terminate($proc, 9);
                throw new RuntimeException('Registration provider timeout.');
            }
            $data = stream_get_contents($pipes[1], 2049);
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            $status = proc_close($proc);
        }
        if ($status !== 0 || ! is_string($data) || strlen($data) > 2048) {
            throw new RuntimeException('Registration provider failed.');
        }

        return json_decode($data, true, 4, JSON_THROW_ON_ERROR);
    }
}
