<?php

namespace App\Services\Authentication;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use JsonException;
use RuntimeException;

final class ProviderVerificationClient
{
    public const string PASSWORD = 'com.epicnova.authentication_provider.password';

    public const string TOTP = 'com.epicnova.authentication_provider.totp';

    private const string VERIFY_PATH = '/providers/v1/verify';

    private const string ACTION_PATH = '/providers/v1/action';

    private const int MAX_RESPONSE_BYTES = 2048;

    private const int MAX_QR_RESPONSE_BYTES = 6144;

    /** @return array{verified: bool, replacement_document: string|null} */
    public function verifyCredential(string $provider, #[\SensitiveParameter] ?string $document, #[\SensitiveParameter] array $fields): array
    {
        $data = $this->request(self::VERIFY_PATH, ['provider_id' => $provider, 'fields' => [
            'contract_version' => 'credential.v1',
            'credential_document' => $document ?? '',
        ] + $fields]);
        if (count($data) !== 2 || ! is_bool($data['verified'] ?? null) || ! array_key_exists('replacement_document', $data)
            || ($data['replacement_document'] !== null && (! $data['verified'] || ! $this->isDocument($data['replacement_document'])))) {
            throw new ProviderVerificationUnavailable;
        }

        return $data;
    }

    /** @return array{token: string, token_digest: string, expires_in: int} */
    public function issuePasswordRecovery(): array
    {
        $data = $this->passwordAction('recovery.issue');
        if (count($data) !== 3 || ! is_string($data['token'] ?? null)
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $data['token']) !== 1
            || ! $this->isDigest($data['token_digest'] ?? null) || ($data['expires_in'] ?? null) !== 900) {
            throw new ProviderVerificationUnavailable;
        }

        return $data;
    }

    public function passwordRecoveryDigest(#[\SensitiveParameter] string $token): string
    {
        $data = $this->passwordAction('recovery.digest', ['token' => $token]);
        if (count($data) !== 1 || ! $this->isDigest($data['token_digest'] ?? null)) {
            throw new ProviderVerificationUnavailable;
        }

        return $data['token_digest'];
    }

    public function preparePasswordRecovery(
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] string $expectedDigest,
        #[\SensitiveParameter] string $password,
    ): ?string {
        $data = $this->passwordAction('recovery.prepare_document', ['token' => $token, 'expected_digest' => $expectedDigest, 'password' => $password]);

        return $this->preparedPassword($data);
    }

    public function preparePassword(#[\SensitiveParameter] string $password): ?string
    {
        return $this->preparedPassword($this->passwordAction('credential.prepare', ['password' => $password]));
    }

    private function preparedPassword(#[\SensitiveParameter] array $data): ?string
    {
        if (count($data) !== 2 || ! is_bool($data['valid'] ?? null) || ! array_key_exists('replacement_document', $data)) {
            throw new ProviderVerificationUnavailable;
        }
        if (! $data['valid'] && $data['replacement_document'] === null) {
            return null;
        }
        if (! $data['valid'] || ! $this->isDocument($data['replacement_document'])) {
            throw new ProviderVerificationUnavailable;
        }

        return $data['replacement_document'];
    }

    /** @return array{pending_document: string, expires_in: int, qr: array{size: int, modules: string}} */
    public function beginTotpEnrollment(#[\SensitiveParameter] string $binding, string $accountLabel): array
    {
        $data = $this->action(self::TOTP, 'totp.enrollment.begin', [
            'enrollment_binding' => $binding,
            'account_label' => $accountLabel,
        ], self::MAX_QR_RESPONSE_BYTES);
        $qr = $data['qr'] ?? null;
        $size = is_array($qr) ? ($qr['size'] ?? null) : null;
        if (count($data) !== 3 || ! $this->isDocument($data['pending_document'] ?? null) || ($data['expires_in'] ?? null) !== 900
            || ! is_int($size) || $size < 21 || $size > 69 || ($size - 17) % 4 !== 0
            || count($qr) !== 2 || ! is_string($qr['modules'] ?? null) || strlen($qr['modules']) !== $size * $size
            || strspn($qr['modules'], '01') !== $size * $size) {
            throw new ProviderVerificationUnavailable;
        }

        return $data;
    }

    public function confirmTotpEnrollment(
        #[\SensitiveParameter] string $binding,
        #[\SensitiveParameter] string $pendingDocument,
        #[\SensitiveParameter] string $code,
    ): ?string {
        $data = $this->action(self::TOTP, 'totp.enrollment.confirm', [
            'enrollment_binding' => $binding,
            'pending_document' => $pendingDocument,
            'code' => $code,
        ]);
        if (count($data) !== 2 || ! is_bool($data['verified'] ?? null) || ! array_key_exists('replacement_document', $data)) {
            throw new ProviderVerificationUnavailable;
        }
        $replacement = $data['replacement_document'];
        if ($data['verified'] ? ! $this->isDocument($replacement) : $replacement !== null) {
            throw new ProviderVerificationUnavailable;
        }

        return $replacement;
    }

    private function isDigest(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[a-f0-9]{64}\z/', $value) === 1;
    }

    /** @param array<string, string> $fields */
    private function passwordAction(string $action, #[\SensitiveParameter] array $fields = []): array
    {
        return $this->action(self::PASSWORD, $action, $fields);
    }

    private function action(string $provider, string $action, #[\SensitiveParameter] array $fields, int $maxBytes = self::MAX_RESPONSE_BYTES): array
    {
        return $this->request(self::ACTION_PATH, ['provider_id' => $provider, 'action' => $action, 'fields' => (object) $fields], $maxBytes);
    }

    private function isDocument(mixed $value): bool
    {
        return is_string($value) && strlen($value) <= 1024 && is_object(json_decode($value, false, 8));
    }

    private function request(string $path, #[\SensitiveParameter] array $fields, int $maxBytes = self::MAX_RESPONSE_BYTES): array
    {
        $deadline = hrtime(true) + 2_000_000_000;
        try {
            $response = Http::asJson()->acceptJson()->withToken($this->credential())
                ->connectTimeout(1)->timeout(2)->withoutRedirecting()
                ->withOptions(['stream' => true, 'read_timeout' => 1, 'proxy' => ''])
                ->post($this->origin().$path, $fields);
            $stream = $response->toPsrResponse()->getBody();
            try {
                if ($response->status() !== 200 || ! preg_match('~\Aapplication/json(?:\s*;|\z)~i', (string) $response->header('Content-Type'))) {
                    throw new ProviderVerificationUnavailable;
                }

                $body = '';
                while (! $stream->eof()) {
                    $chunk = $stream->read($maxBytes + 1 - strlen($body));
                    $body .= $chunk;
                    if (($chunk === '' && ! $stream->eof()) || strlen($body) > $maxBytes || hrtime(true) > $deadline) {
                        throw new ProviderVerificationUnavailable;
                    }
                }
            } finally {
                $stream->close();
            }
            $data = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
        } catch (ConnectionException|JsonException|RuntimeException) {
            throw new ProviderVerificationUnavailable;
        }

        if (! is_array($data) || array_is_list($data)) {
            throw new ProviderVerificationUnavailable;
        }

        return $data;
    }

    private function origin(): string
    {
        $origin = config('authentication-providers.gateway.origin');
        if (! is_string($origin) || preg_match('~[\x00-\x20\x7f]~', $origin) === 1) {
            throw new ProviderVerificationUnavailable;
        }

        $parts = parse_url($origin);
        $scheme = $parts['scheme'] ?? null;
        $internal = config('authentication-providers.gateway.allow_internal_http')
            && in_array($origin, ['http://gateway-runtime:8090', 'http://gateway-runtime:8090/'], true);
        if (($scheme !== 'https' && ! $internal) || ! is_string($parts['host'] ?? null)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])
            || ! in_array($parts['path'] ?? '', ['', '/'], true)) {
            throw new ProviderVerificationUnavailable;
        }

        return rtrim($origin, '/');
    }

    private function credential(): string
    {
        $file = config('authentication-providers.gateway.token_file');
        $value = is_string($file) && is_file($file) ? @file_get_contents($file, length: 46) : false;
        if (! is_string($value) || preg_match('~\A([a-zA-Z0-9_-]{43})(?:\r?\n)?\z~', $value, $matched) !== 1) {
            throw new ProviderVerificationUnavailable;
        }

        return $matched[1];
    }
}
