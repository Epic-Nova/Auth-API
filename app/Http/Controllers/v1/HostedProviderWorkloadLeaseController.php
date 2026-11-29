<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\HostedProviderWorkloadAccess;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use JsonException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

final class HostedProviderWorkloadLeaseController extends Controller
{
    public function __invoke(Request $request, HostedProviderWorkloadAccess $workloads): JsonResponse|Response
    {
        $input = $this->input($request);
        if ($input === null) {
            return $this->denial(422);
        }

        $authorization = $request->headers->all('Authorization');
        $bearer = count($authorization) === 1 && strlen($authorization[0]) <= 8199
            && preg_match('/\ABearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\z/i', $authorization[0], $match) === 1
            ? $match[1] : null;

        try {
            $workloads->activateLaunchLease($bearer, $input['provider_id'], $input['version'], $input['sha256']);
        } catch (HttpExceptionInterface $exception) {
            return $this->denial($exception->getStatusCode());
        }

        return response()->noContent(204, ['Cache-Control' => 'no-store']);
    }

    /** @return array{provider_id: string, version: string, sha256: string}|null */
    private function input(Request $request): ?array
    {
        $encoding = $request->headers->all('Content-Encoding');
        if (! $request->isJson() || $request->query() !== [] || ($encoding !== [] && $encoding !== ['identity'])
            || strlen($request->getContent()) > 512) {
            return null;
        }

        try {
            $data = json_decode($request->getContent(), true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        return is_array($data) && count($data) === 3
            && is_string($data['provider_id'] ?? null)
            && preg_match('/\Acom\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}\z/', $data['provider_id']) === 1
            && is_string($data['version'] ?? null) && preg_match('/\A[0-9]{1,8}(?:\.[0-9]{1,8}){2}\z/', $data['version']) === 1
            && is_string($data['sha256'] ?? null) && preg_match('/\A[a-f0-9]{64}\z/', $data['sha256']) === 1 ? $data : null;
    }

    private function denial(int $status): JsonResponse
    {
        return response()->json(['error' => 'Provider workload lease request failed.'], $status, ['Cache-Control' => 'no-store']);
    }
}
