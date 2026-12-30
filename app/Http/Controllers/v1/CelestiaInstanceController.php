<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\ProviderMeshPrincipal;
use App\Services\BearerTokenService;
use App\Services\MeshPrimaryElection;
use App\Services\NetworkApplicationOwnership;
use App\Services\PackageRegistryState;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Throwable;

class CelestiaInstanceController extends Controller
{
    private const CACHE_INDEX = 'celestia:mesh:v2:instances';

    private const CACHE_RECORD_PREFIX = 'celestia:mesh:v2:instance:';

    private const MAX_ACTIVE_INSTANCES = 256;

    /** @required-permission mesh.registry.read */
    public function index(Request $request, BearerTokenService $tokens): JsonResponse
    {
        if (! $this->allows($request, $tokens, 'mesh.registry.read')) {
            return response()->json(['error' => 'forbidden'], 403);
        }

        return response()->json([
            'feature' => 'celestia-instances', 'version' => 'v1',
            'capabilities' => CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'celestia-instances'),
            'instances' => $this->activeInstances(),
            'election_policy' => config('celestia.mesh.election'),
        ]);
    }

    /** @required-permission mesh.registry.write */
    public function heartbeat(Request $request, MeshPrimaryElection $election): JsonResponse
    {
        $data = $request->validate([
            'instance_id' => ['required', 'string', 'max:128', 'regex:/\A[A-Za-z0-9][A-Za-z0-9._:-]*\z/'],
            'mesh_endpoint' => ['required', 'url:http,https', 'max:2048'],
            'health' => ['required', 'in:healthy,degraded,unhealthy'],
            'operator_priority' => ['nullable', 'integer', 'min:0', 'max:1000000'],
            'uptime_seconds' => ['nullable', 'integer', 'min:0'],
            'capabilities' => ['nullable', 'array', 'max:128'],
            'capabilities.*' => ['string', 'max:128'],
            'vote_term' => ['required_with:vote_candidate', 'integer', 'min:1'],
            'vote_candidate' => ['required_with:vote_term', 'string', 'max:128', 'regex:/\A[A-Za-z][A-Za-z0-9._:-]*\z/'],
        ]);
        if (! $this->canPublish($request->attributes->get('bearer_payload', []), $data)) {
            return response()->json(['error' => 'forbidden'], 403);
        }
        $ttl = max(10, min(300, (int) config('celestia.mesh.heartbeat_ttl_seconds', 45)));
        $isMeshNode = ! ProviderMeshPrincipal::allows($request->attributes->get('bearer_payload', []), 'mesh.registry.write');
        $accepted = Cache::lock(self::CACHE_INDEX.':lock', 5)->get(function () use ($data, $ttl, $election, $isMeshNode): ?array {
            $ids = $this->activeIds();
            $id = $data['instance_id'];
            if (! isset($ids[$id]) && count($ids) >= self::MAX_ACTIVE_INSTANCES) {
                return null;
            }

            $seenAt = now();
            $expiresAt = $seenAt->copy()->addSeconds($ttl);
            $record = [...array_diff_key($data, ['vote_term' => true, 'vote_candidate' => true]), 'last_seen_at' => $seenAt->toIso8601String(), 'expires_at' => $expiresAt->toIso8601String()];
            if (! Cache::put(self::CACHE_RECORD_PREFIX.$id, $record, $expiresAt)) {
                return null;
            }

            $ids[$id] = $expiresAt->timestamp;

            if (! Cache::put(self::CACHE_INDEX, $ids, 300)) {
                return null;
            }

            return ['election' => $isMeshNode && in_array('mesh.primary', $data['capabilities'] ?? [], true)
                ? $election->vote($data, $this->activeInstances())
                : $election->snapshot($this->activeInstances())];
        });
        if (! is_array($accepted)) {
            return response()->json(['error' => 'mesh_registry_unavailable'], 503);
        }

        return response()->json(['status' => 'accepted', 'heartbeat_ttl_seconds' => $ttl, ...$accepted]);
    }

    /** @required-permission mesh.registry.read */
    public function election(Request $request, BearerTokenService $tokens, MeshPrimaryElection $election): JsonResponse
    {
        if (! $this->allows($request, $tokens, 'mesh.registry.read')) {
            return response()->json(['error' => 'forbidden'], 403);
        }
        $instances = $this->activeInstances();

        return response()->json([
            'instances' => $instances,
            'policy' => config('celestia.mesh.election'),
            'election' => $election->snapshot($instances),
        ], headers: ['Cache-Control' => 'no-store']);
    }

    /** A native administrator can observe membership without a service credential. */
    public function operatorSnapshot(Request $request, MeshPrimaryElection $election, NetworkApplicationOwnership $accounts): JsonResponse
    {
        $claims = $request->attributes->get('bearer_payload', []);
        if (! NativeOperatorAccess::recognizes($claims) || $accounts->verifiedOwner($claims) === null) {
            return response()->json(['error' => 'forbidden'], 403, ['Cache-Control' => 'no-store']);
        }

        $instances = $this->activeInstances();

        return response()->json([
            'instances' => array_map(static fn (array $row): array => array_intersect_key($row, [
                'instance_id' => true, 'health' => true, 'expires_at' => true,
            ]), $instances),
            'policy' => ['minimum_quorum' => config('celestia.mesh.election.minimum_quorum')],
            'election' => $election->snapshot($instances),
        ], headers: ['Cache-Control' => 'no-store']);
    }

    public function replicaPlan(Request $request, MeshPrimaryElection $election, PackageRegistryState $registry): JsonResponse
    {
        $input = $request->validate([
            'worker' => ['required', 'string', 'regex:/\A[A-Za-z][A-Za-z0-9._:-]{0,127}\z/'],
            'service' => ['required', 'string', 'regex:/\A[a-z][a-z0-9-]{0,63}\z/'],
            'environment' => ['required', 'in:development,staging,production'],
            'deployment' => ['required', 'in:testing,alpha,beta,release'],
        ]);

        $instances = $this->activeInstances();
        $worker = collect($instances)->firstWhere('instance_id', $input['worker']);
        $claims = $request->attributes->get('bearer_payload', []);
        abort_if($worker === null || $worker['health'] !== 'healthy'
            || ProviderMeshPrincipal::allows($claims, 'mesh.registry.write')
            || ! $this->canPublish($claims, [...$worker, 'capabilities' => ['mesh.replica']]), 403);
        $client = OAuthClient::query()->findOrFail($claims['client_id']);
        $node = Server::query()->findOrFail($client->ApplicationIdentity);
        $scope = implode(':', [$input['environment'], $input['deployment'], $input['service']]);
        $binding = $node->InfrastructureBootstrap['mesh_registry'][$input['worker']]['replicas'][$scope] ?? null;
        abort_unless(is_array($binding) && is_string($binding['application_id'] ?? null)
            && is_string($binding['registry_shard'] ?? null) && is_string($binding['package_id'] ?? null), 403);

        $lease = $election->snapshot($instances);
        abort_unless(is_string($lease['primary'] ?? null) && $lease['expires_at'] > now()->timestamp, 503);
        $profile = Server::query()->where('bIsActive', true)->findOrFail($binding['application_id']);
        abort_unless(($profile->InfrastructureBootstrap['service'] ?? null) === $input['service'], 409);
        $registryProfile = Server::query()->where('bIsActive', true)->where('ShardIdentifier', $binding['registry_shard'])->firstOrFail();
        abort_unless(($registryProfile->InfrastructureBootstrap['service'] ?? null) === 'package-registry', 409);
        $snapshot = $registry->readAssignments($registryProfile);
        $pins = array_values(array_filter((array) data_get($snapshot, 'state.assignments', []), static function (mixed $pin) use ($input, $binding): bool {
            return is_object($pin) && ! property_exists($pin, 'instance')
                && ($pin->environment ?? null) === $input['environment'] && ($pin->deployment ?? null) === $input['deployment']
                && ($pin->service ?? null) === $input['service'] && ($pin->package ?? null) === $binding['package_id'];
        }));

        return response()->json([
            'election' => $lease,
            'revision' => $snapshot['revision'],
            'assignments' => $pins,
            'scaling' => (object) ($profile->InfrastructureScaling['horizontal'] ?? []),
        ], headers: ['Cache-Control' => 'no-store']);
    }

    /** @required-permission celestia.update.read */
    public function updateManifest(Request $request, BearerTokenService $tokens): JsonResponse
    {
        if (! $this->allows($request, $tokens, 'celestia.update.read')) {
            return response()->json(['error' => 'forbidden'], 403);
        }

        return response()->json(['update' => config('celestia.updates')]);
    }

    private function activeInstances(): array
    {
        $keys = array_map(static fn (string|int $id): string => self::CACHE_RECORD_PREFIX.$id, array_keys($this->activeIds()));
        $out = array_values(array_filter(Cache::many($keys), 'is_array'));
        usort($out, fn (array $a, array $b) => $a['instance_id'] <=> $b['instance_id']);

        return $out;
    }

    /** @return array<string, int> */
    private function activeIds(): array
    {
        $now = now()->timestamp;

        return array_filter(Cache::get(self::CACHE_INDEX, []), static fn (int $expiry): bool => $expiry > $now);
    }

    private function canPublish(array $claims, array $data): bool
    {
        $id = $data['instance_id'];
        $endpoint = $data['mesh_endpoint'];
        $url = parse_url($endpoint);
        if ($url === false || isset($url['user']) || isset($url['pass']) || isset($url['query']) || isset($url['fragment'])) {
            return false;
        }

        $providerHost = config('celestia.mesh.provider_host_instance_id');
        if (ProviderMeshPrincipal::allows($claims, 'mesh.registry.write')) {
            return $id === $providerHost && $endpoint === config('celestia.mesh.provider_host_endpoint');
        }

        $clientId = $claims['client_id'] ?? null;
        $scopes = $claims['Scopes'] ?? null;
        if ($id === $providerHost || ! is_string($clientId) || ($claims['sub'] ?? null) !== ['client_id:'.$clientId]
            || ($claims['grant_type'] ?? null) !== 'client_credentials' || ($claims['aud'] ?? null) !== ['celestianova']
            || ! is_array($scopes) || ! in_array('mesh.registry.write', $scopes, true)) {
            return false;
        }

        $client = OAuthClient::query()->find($clientId);
        if ($client?->getKey() !== $clientId || ! $client->IsActive || $client->ApplicationIdentity === null
            || ! in_array('mesh.registry.write', $client->AllowedScopes ?? [], true)
            || ! in_array('celestianova', $client->AllowedAudiences ?? [], true)) {
            return false;
        }

        $server = Server::query()->with('authenticatable')->find($client->ApplicationIdentity);
        $binding = $server?->InfrastructureBootstrap['mesh_registry'][$id] ?? null;
        $allowedCapabilities = $binding['capabilities'] ?? [];

        return $server?->authenticatable !== null && $server->bIsActive && is_array($binding)
            && ($binding['endpoint'] ?? null) === $endpoint
            && is_array($allowedCapabilities) && array_diff($data['capabilities'] ?? [], $allowedCapabilities) === [];
    }

    private function allows(Request $request, BearerTokenService $tokens, string $scope): bool
    {
        try {
            $payload = $tokens->resolvePayloadFromBearer($request->bearerToken());
        } catch (Throwable) {
            return false;
        }

        return in_array($scope, $payload['Scopes'] ?? [], true)
            && (in_array($scope, $payload['Permissions'] ?? [], true) || ProviderMeshPrincipal::allows($payload, $scope));
    }
}
