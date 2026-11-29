<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\HostedProviderCredentialAccess;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use JsonException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

final class HostedProviderCredentialController extends Controller
{
    private const array FIELDS = ['provider_id', 'purpose', 'account_id', 'enrollment_id', 'invocation'];

    public function __invoke(Request $request, HostedProviderCredentialAccess $credentials): JsonResponse
    {
        $input = $this->input($request);
        if ($input === null) {
            return $this->result(['error' => 'Invalid provider credential request.'], 422);
        }

        $authorization = $request->headers->all('Authorization');
        $bearer = count($authorization) === 1 && strlen($authorization[0]) <= 8199
            && preg_match('/\ABearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\z/i', $authorization[0], $match) === 1
            ? $match[1] : null;

        try {
            $result = $credentials->consume(
                $bearer, $input['provider_id'], $input['purpose'], $input['account_id'], $input['enrollment_id'], $input['invocation'],
            );
        } catch (HttpExceptionInterface $exception) {
            return $this->result(['error' => 'Provider credential invocation failed.'], $exception->getStatusCode());
        }

        return $this->result($result);
    }

    /** @return array{provider_id: string, purpose: string, account_id: string, enrollment_id: string, invocation: string}|null */
    private function input(Request $request): ?array
    {
        $encoding = $request->headers->all('Content-Encoding');
        if (! $request->isJson() || $request->query() !== [] || ($encoding !== [] && $encoding !== ['identity'])
            || strlen($request->getContent()) > 1024) {
            return null;
        }

        try {
            $input = json_decode($request->getContent(), true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        return is_array($input) && count($input) === count(self::FIELDS)
            && array_all(self::FIELDS, fn (string $field): bool => is_string($input[$field] ?? null)) ? $input : null;
    }

    private function result(array $data, int $status = 200): JsonResponse
    {
        return response()->json($data, $status, ['Cache-Control' => 'no-store']);
    }
}
