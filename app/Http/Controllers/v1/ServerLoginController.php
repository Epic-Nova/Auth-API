<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\InfrastructureAccessRequest;
use App\Http\Requests\v1\ServerLoginRequest;
use App\Http\Resources\v1\WorkloadProfileResource;
use App\Models\Authentication\Account;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Services\BearerTokenService;
use App\Services\PackageRegistryState;
use App\Services\ServerLoginService;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use RuntimeException;

class ServerLoginController extends Controller
{
    public function store(ServerLoginRequest $request, ServerLoginService $serverLogin): Response
    {
        $input = $request->validated();
        $peerIp = $request->server('REMOTE_ADDR');
        abort_unless(is_string($peerIp) && filter_var($peerIp, FILTER_VALIDATE_IP), 403);
        $ciphertext = $serverLogin->issue($input['application_id'], $input['instance_id'], $peerIp);

        return response($ciphertext, 200, ['Content-Type' => 'application/jose', 'Cache-Control' => 'no-store']);
    }

    public function profile(Request $request, string $shard, BearerTokenService $tokens): JsonResponse
    {
        [$server] = $this->authorizedWorkload($request, $shard, $tokens);

        return (new WorkloadProfileResource($server))->response()->header('Cache-Control', 'no-store');
    }

    public function registryState(Request $request, string $shard, string $area, BearerTokenService $tokens, PackageRegistryState $state): JsonResponse
    {
        [$server, $payload] = $this->authorizedWorkload($request, $shard, $tokens);
        abort_unless(($server->InfrastructureBootstrap['service'] ?? null) === 'package-registry'
            && is_array($payload['Roles'] ?? null)
            && in_array('com.epicnova.roles.package-registry-workload', $payload['Roles'], true)
            && $server->authenticatable->roles()->whereKey('com.epicnova.roles.package-registry-workload')->exists(), 403);

        $value = match ([$area, $request->isMethod('GET')]) {
            ['assignments', true] => $state->readAssignments($server),
            ['assignments', false] => $state->storeAssignments($server, $request->getContent()),
            ['state', true] => $state->read($server),
            ['state', false] => $state->store($server, $request->getContent()),
        };

        return response()->json($value, headers: ['Cache-Control' => 'no-store']);
    }

    public function verifyInfrastructureAccess(InfrastructureAccessRequest $request, BearerTokenService $tokens): JsonResponse
    {
        $input = $request->validated();
        [$server, $payload] = $this->authorizedWorkload($request, $input['shard_id'], $tokens);
        $scope = $input['capability'];
        $policy = $server->InfrastructureBootstrap['access'] ?? null;
        $scopes = $payload['Scopes'] ?? [];
        $tokenAllowed = is_array($scopes) && in_array($scope, $scopes, true);
        if (str_starts_with($scope, 'gateway.')) {
            $gatewayPolicy = $policy['gateway'] ?? [];
            $profileAllowed = is_array($gatewayPolicy) && in_array(substr($scope, strlen('gateway.')), $gatewayPolicy, true);
        } elseif (in_array($scope, InfrastructureAccessRequest::STORAGE_CAPABILITIES, true)) {
            $accounts = $policy['storage'][substr($scope, strlen('storage.'))] ?? [];
            $profileAllowed = $this->allowsStorage($server, $input['application_id'], $input['account_id'], $accounts);
        } else {
            $prefixes = $policy['kvs'][substr($scope, strlen('keyforge.kvs.'))] ?? [];
            $profileAllowed = is_array($prefixes) && array_any($prefixes, static fn (mixed $prefix): bool => is_string($prefix)
                && preg_match('/\A[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*\.\z/', $prefix) === 1
                && str_starts_with($input['key'], $prefix));
        }

        return response()->json([
            'allowed' => $tokenAllowed && $profileAllowed,
            'token_allowed' => $tokenAllowed,
            'profile_allowed' => $profileAllowed,
        ], $tokenAllowed && $profileAllowed ? 200 : 403, ['Cache-Control' => 'no-store']);
    }

    private function allowsStorage(Server $server, string $application, string $account, mixed $accounts): bool
    {
        if ($server->getKey() !== $application || ! is_array($accounts) || ! array_is_list($accounts)
            || count($accounts) > 128 || ! in_array($account, $accounts, true)) {
            return false;
        }

        return Account::query()->whereKey($account)->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn (Builder $identity) => $identity->where('AuthenticatableType', 'Account'))
            ->value('AccountIdentifier') === $account;
    }

    /** @return array{Server, array<string, mixed>} */
    private function authorizedWorkload(Request $request, string $shard, BearerTokenService $tokens): array
    {
        try {
            $payload = $tokens->resolvePayloadFromBearer($request->bearerToken(), $shard);
        } catch (RuntimeException) {
            abort(401, 'A valid workload token is required.');
        }

        abort_unless(($payload['token_use'] ?? null) === IssuedToken::WORKLOAD_USE
            && ($payload['application_id'] ?? null) === $shard, 403);

        $server = Server::query()->with('authenticatable')->where('ShardIdentifier', $shard)->first();
        abort_unless($server !== null && $server->ShardIdentifier === $shard && $server->bIsActive
            && $server->authenticatable !== null
            && ($payload['sub'] ?? null) === ['authenticatable_id:'.$server->getKey()], 403);

        return [$server, $payload];
    }
}
