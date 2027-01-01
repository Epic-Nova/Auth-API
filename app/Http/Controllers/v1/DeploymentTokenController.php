<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\DeploymentTokenRequest;
use App\Services\Authentication\DeploymentTokenAccess;
use App\Services\BearerTokenService;
use Illuminate\Database\QueryException;
use Illuminate\Http\JsonResponse;
use RuntimeException;

final class DeploymentTokenController extends Controller
{
    public function __invoke(DeploymentTokenRequest $request, DeploymentTokenAccess $access, BearerTokenService $tokens): JsonResponse
    {
        $target = $request->validated('target');
        try {
            $result = $access->issue(
                $access->authenticate($request, $tokens), $target['environment'], $target['deployment'],
                $target['shard'], $target['bMinimizeTokenSize'] ?? false, $target['network'] ?? null,
            );
        } catch (RuntimeException $exception) {
            $status = $exception instanceof QueryException ? 503 : match ($exception->getCode()) {
                403, 422, 503 => $exception->getCode(),
                default => 401,
            };

            return response()->json(['error' => $status === 422 ? 'Set bMinimizeTokenSize to true.' : 'Deployment token unavailable.'],
                $status, ['Cache-Control' => 'no-store']);
        }

        return response()->json($result, 200, ['Cache-Control' => 'no-store']);
    }
}
