<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;

final class NetworkApplicationController extends Controller
{
    public function index(Request $request, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $payload = $request->attributes->get('bearer_payload');
        $owner = is_array($payload) ? $ownership->verifiedOwner($payload) : null;
        abort_if($owner === null, 403, 'An active network administrator Account session is required.');

        $validated = Validator::make($request->query(), [
            'page' => ['sometimes', 'integer', 'min:1', 'max:100'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:100'],
        ])->validate();
        $page = (int) ($validated['page'] ?? 1);
        $perPage = (int) ($validated['per_page'] ?? 20);
        $result = $ownership->page($owner, $page, $perPage);

        return response()->json([
            'schema_version' => 1,
            'data' => $result['data'],
            'pagination' => ['page' => $page, 'per_page' => $perPage, 'total' => $result['total']],
        ], 200, ['Cache-Control' => 'no-store']);
    }

    public function scaling(Request $request, string $application, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $payload = $request->attributes->get('bearer_payload');
        $owner = is_array($payload) ? $ownership->verifiedOwner($payload) : null;
        abort_if($owner === null, 403, 'An active network administrator Account session is required.');
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Application')
            ->where('ApplicationOwnerAccountIdentifier', $owner->getKey())->findOrFail($application);

        $profile = Server::query()->where('bIsActive', true)->findOrFail($identity->getKey());
        if ($request->isMethod('PUT')) {
            $input = $request->validate([
                'enabled' => ['required', 'boolean'],
                'min_replicas' => ['required', 'integer', 'min:1', 'max:16'],
                'max_replicas' => ['required', 'integer', 'gte:min_replicas', 'max:16'],
                'scale_up_percent' => ['required', 'integer', 'min:1', 'max:100'],
                'scale_down_percent' => ['required', 'integer', 'min:0', 'lt:scale_up_percent'],
                'cooldown_seconds' => ['required', 'integer', 'min:10', 'max:3600'],
            ]);
            $policy = array_map(static fn (mixed $value): int => (int) $value, $input);
            $policy['enabled'] = (bool) $input['enabled'];
            $profile = DB::connection('RestrictionsConnection')->transaction(function () use ($profile, $policy): Server {
                $locked = Server::query()->where('bIsActive', true)->lockForUpdate()->findOrFail($profile->getKey());
                $locked->forceFill(['InfrastructureScaling' => [
                    ...($locked->InfrastructureScaling ?? []),
                    'horizontal' => $policy,
                ]])->saveOrFail();

                return $locked;
            });
        }

        return response()->json([
            'application_id' => $identity->getKey(),
            'shard_id' => $profile->ShardIdentifier,
            'service' => $profile->InfrastructureBootstrap['service'] ?? null,
            'policy' => (object) Arr::only($profile->InfrastructureScaling['horizontal'] ?? [], [
                'enabled', 'min_replicas', 'max_replicas', 'scale_up_percent', 'scale_down_percent', 'cooldown_seconds',
            ]),
        ], 200, ['Cache-Control' => 'no-store']);
    }
}
