<?php

namespace App\Services;

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use JsonException;
use RuntimeException;

final readonly class KeyForgeInstanceAuthority implements ServerInstanceAuthority
{
    private const int MAX_RESPONSE_BYTES = 16_384;

    public function __construct(
        private string $baseUrl,
        private string $tokenFile,
        private bool $allowInternalHttp = false,
    ) {}

    public function authorizeLogin(string $shardIdentifier, string $instanceId, string $clientIp): ?ServerInstanceKey
    {
        $response = $this->request('/v1/authority/authorize', [
            'shard_id' => $shardIdentifier,
            'instance_id' => $instanceId,
            'peer_ip' => $clientIp,
        ]);

        if ($response->notFound()) {
            $response->toPsrResponse()->getBody()->close();

            return null;
        }

        $data = $this->readResponse($response);
        if (! is_string($data['key_id'] ?? null)
            || ! preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z/', $data['key_id'])
            || ! is_string($data['public_key'] ?? null)
            || ! str_starts_with($data['public_key'], '-----BEGIN PUBLIC KEY-----')
            || strlen($data['public_key']) > 8192) {
            throw new RuntimeException('The instance authority returned invalid key data.');
        }

        return new ServerInstanceKey($data['key_id'], $data['public_key']);
    }

    public function isActive(string $shardIdentifier, string $instanceId, string $keyIdentifier): bool
    {
        $data = $this->readResponse($this->request('/v1/authority/active', [
            'shard_id' => $shardIdentifier,
            'instance_id' => $instanceId,
            'key_id' => $keyIdentifier,
        ]));

        if (! is_bool($data['active'] ?? null)) {
            throw new RuntimeException('The instance authority returned an invalid activity decision.');
        }

        return $data['active'];
    }

    private function request(string $path, array $data): Response
    {
        $url = parse_url($this->baseUrl);
        $scheme = $url['scheme'] ?? '';
        $host = $url['host'] ?? '';
        $internalHttp = $this->allowInternalHttp && $scheme === 'http' && $host === 'keyforge' && ($url['port'] ?? null) === 8070;

        if ($host === '' || (! $internalHttp && $scheme !== 'https')
            || isset($url['user']) || isset($url['pass']) || isset($url['query']) || isset($url['fragment'])
            || ! in_array($url['path'] ?? '', ['', '/'], true)) {
            throw new RuntimeException('The instance authority endpoint is invalid.');
        }

        $token = $this->tokenFile !== '' && is_file($this->tokenFile)
            ? @file_get_contents($this->tokenFile, length: 515)
            : false;
        if ($token === false || strlen($token) > 514 || ! preg_match('/\A[!-~]{32,512}\z/', trim($token))) {
            throw new RuntimeException('The instance authority credential is unavailable.');
        }

        return Http::asJson()->acceptJson()->withToken(trim($token))
            ->connectTimeout(1)->timeout(2)->withoutRedirecting()
            ->withOptions(['stream' => true, 'read_timeout' => 1])
            ->post(rtrim($this->baseUrl, '/').$path, $data);
    }

    private function readResponse(Response $response): array
    {
        $stream = $response->toPsrResponse()->getBody();
        $body = '';
        $deadline = hrtime(true) + 2_000_000_000;

        try {
            if ($response->status() !== 200) {
                throw new RuntimeException('The instance authority is unavailable.');
            }

            while (! $stream->eof()) {
                $chunk = $stream->read(self::MAX_RESPONSE_BYTES + 1 - strlen($body));
                $body .= $chunk;

                if (($chunk === '' && ! $stream->eof()) || strlen($body) > self::MAX_RESPONSE_BYTES || hrtime(true) > $deadline) {
                    throw new RuntimeException('The instance authority response exceeded its bounds.');
                }
            }
        } finally {
            $stream->close();
        }

        try {
            $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new RuntimeException('The instance authority returned invalid JSON.');
        }

        if (! is_array($data)) {
            throw new RuntimeException('The instance authority returned invalid JSON.');
        }

        return $data;
    }
}
