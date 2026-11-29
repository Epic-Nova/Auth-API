<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;
use Throwable;

final class StorageCatalogClient
{
    public const string UUID = '/\A[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}\z/D';

    public const string ITEM = '/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z/D';

    private const int MAXIMUM_RESPONSE = 4096;

    public function status(): array
    {
        $data = $this->fetch();
        abort_unless(count($data) === 2 && ($data['service'] ?? null) === 'nova-storage' && ($data['status'] ?? null) === 'ready', 503);

        return $data;
    }

    public function definition(string $application, string $item): array
    {
        $data = $this->fetch(['application_id' => $application, 'item_id' => $item]);
        $reference = $data['reference'] ?? null;
        $version = $data['version'] ?? null;
        $digest = $data['sha256'] ?? null;
        abort_unless(count($data) === 5 && ($data['application_id'] ?? null) === $application && ($data['item_id'] ?? null) === $item
            && self::publicReference($reference, $application)
            && is_string($version) && strlen($version) <= 64
            && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?(?:\+[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\z/D', $version) === 1
            && is_string($digest) && preg_match('/\A[a-f0-9]{64}\z/D', $digest) === 1, 503);

        return $data;
    }

    private static function publicReference(mixed $reference, string $application): bool
    {
        if (! is_string($reference)) {
            return false;
        }
        foreach (['cdn:Public/', 'cdn:Public:Application/'.$application.'/'] as $prefix) {
            if (str_starts_with($reference, $prefix)) {
                $suffix = substr($reference, strlen($prefix));

                return strlen($suffix) <= 240 && preg_match('/\A[A-Za-z0-9_-][A-Za-z0-9._-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]*)*\z/D', $suffix) === 1;
            }
        }

        return false;
    }

    private function fetch(?array $query = null): array
    {
        $origin = config('infrastructure.storage_catalog_origin');
        abort_unless(is_string($origin) && strlen($origin) <= 512 && (
            preg_match('~\Ahttps://(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?\z~D', $origin) === 1
            || (config('infrastructure.storage_catalog_allow_internal_http') === true && $origin === 'http://storage-api:8075')
        ), 503);
        $token = $query === null ? null : $this->credential();
        try {
            $request = Http::acceptJson()->connectTimeout(1)->timeout(5)->withoutRedirecting()->withOptions(['stream' => true]);
            $response = $query === null ? $request->get($origin.'/health') : $request->withHeader('X-Storage-Catalog-Read', $token)
                ->post($origin.'/storage/v1/catalog/item-definition', $query);
            $body = $response->toPsrResponse()->getBody();
            $raw = '';
            try {
                while (! $body->eof() && strlen($raw) <= self::MAXIMUM_RESPONSE) {
                    $chunk = $body->read(self::MAXIMUM_RESPONSE + 1 - strlen($raw));
                    if ($chunk === '') {
                        break;
                    }
                    $raw .= $chunk;
                }
                $document = strlen($raw) <= self::MAXIMUM_RESPONSE && $body->eof() ? json_decode($raw, true, 8) : null;
            } finally {
                $body->close();
            }
        } catch (Throwable) {
            abort(503, 'The Storage catalog is unavailable.');
        }

        abort_if($query !== null && $response->notFound(), 404, 'Item definition not found.');
        abort_unless($response->ok() && $response->header('Content-Type') === 'application/json' && is_array($document)
            && count($document) === 2 && ($document['schema_version'] ?? null) === 1 && is_array($document['data'] ?? null), 503);

        return $document['data'];
    }

    private function credential(): string
    {
        $file = config('infrastructure.storage_catalog_token_file');
        $absolute = is_string($file) && (str_starts_with($file, '/') || preg_match('~\A[A-Za-z]:[/\\\\]~', $file) === 1);
        $token = $absolute ? @file_get_contents($file, length: 45) : false;
        abort_unless(is_string($token) && preg_match('/\A[A-Za-z0-9_-]{43}\n?\z/D', $token) === 1, 503);

        return rtrim($token, "\n");
    }
}
