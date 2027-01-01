<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\DeploymentPolicy;
use App\Services\Authentication\DeploymentTokenAccess;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\BearerTokenService;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\QueryException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use RuntimeException;

final class InternalDeploymentAccessController extends Controller
{
    public function __construct(
        private DeploymentPolicy $policy,
        private DeploymentTokenAccess $access,
        private BearerTokenService $tokens,
    ) {}

    /** A shared hostname derives its complete target from the verified credential. */
    public function context(Request $request): JsonResponse
    {
        if (! $this->trusted($request) || preg_match('/\A\s*\{\s*\}\s*\z/', $request->getContent()) !== 1) {
            return $this->decision(403);
        }
        try {
            $claims = $this->access->authenticate($request, $this->tokens);
        } catch (RuntimeException $exception) {
            return $this->failure($exception);
        }
        // Native clients connect to the chosen network's own operator API.
        // They never select a deployment or qualify for a direct instance bypass.
        if (NativeOperatorAccess::recognizes($claims)) {
            if (! in_array(NetworkApplicationOwnership::ROLE, $claims['Roles'], true)) {
                return $this->decision(403);
            }

            return response()->json(['allowed' => true, 'native_operator' => true], 200, ['Cache-Control' => 'no-store']);
        }
        if (! DeploymentTokenAccess::isBound($claims)) {
            return $this->decision(403);
        }

        return response()->json([
            'allowed' => true,
            'environment' => $claims['Environment'],
            'deployment' => $claims['Deployment'],
            'shard' => $claims['Shard'],
        ], 200, ['Cache-Control' => 'no-store']);
    }

    public function __invoke(Request $request): JsonResponse
    {
        if (! $this->trusted($request)) {
            return $this->decision(403);
        }
        $input = json_decode($request->getContent(), true, 4);
        if (! is_array($input) || array_diff(array_keys($input), ['instance_id', 'environment', 'deployment', 'shard']) !== []
            || ! is_string($input['instance_id'] ?? null)
            || preg_match('~\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z~', $input['instance_id']) !== 1
            || ! in_array($input['environment'] ?? null, DeploymentPolicy::ENVIRONMENTS, true)
            || ! in_array($input['deployment'] ?? null, DeploymentPolicy::DEPLOYMENTS, true)
            || (array_key_exists('shard', $input) && ! DeploymentPolicy::validShard($input['shard']))) {
            return $this->decision(422);
        }

        try {
            $claims = $this->access->authenticate($request, $this->tokens);
            if (DeploymentTokenAccess::isBound($claims)) {
                // A network switch selects a Primary, never a direct instance.
                $allowed = ! isset($claims['Network'])
                    && $claims['Environment'] === $input['environment'] && $claims['Deployment'] === $input['deployment']
                    && (! isset($input['shard']) || $claims['Shard'] === $input['shard'])
                    && in_array(DeploymentPolicy::BYPASS, $claims['Permissions'], true);
            } else {
                $grants = $this->policy->grants($claims, direct: true);
                $allowed = in_array(DeploymentPolicy::BYPASS, $grants['Permissions'], true)
                    && (! isset($input['shard']) || $this->policy->permitsShard($grants, $input['shard']))
                    && $this->policy->permits($grants, $input['environment'], $input['deployment']);
            }
        } catch (RuntimeException $exception) {
            return $this->failure($exception);
        }

        return $this->decision($allowed ? 200 : 403);
    }

    private function trusted(Request $request): bool
    {
        return DeploymentPolicy::trustedGateway($request)
            && $request->isJson() && $request->query() === [] && strlen($request->getContent()) <= 512;
    }

    private function failure(RuntimeException $exception): JsonResponse
    {
        return $this->decision($exception instanceof QueryException ? 503 : match ($exception->getCode()) {
            403, 503 => $exception->getCode(),
            default => 401,
        });
    }

    private function decision(int $status): JsonResponse
    {
        return response()->json(['allowed' => $status === 200], $status, ['Cache-Control' => 'no-store']);
    }
}
