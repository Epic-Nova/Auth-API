<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\CdnAssetSelection;
use App\Services\CdnContentAccess;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use JsonException;

final class CdnReadPolicyController extends Controller
{
    public function __invoke(Request $request, CdnContentAccess $access): JsonResponse
    {
        $actor = $access->actor($request->bearerToken());
        abort_if($actor === null, 401);
        abort_unless($actor['can_manage_policies'], 403);

        $method = $request->method();
        $reading = $request->isMethod('GET');
        $input = $reading ? $request->query() : $this->command($request);
        $options = match ($method) {
            'GET' => [],
            'PUT' => ['confirm', 'grant_accounts', 'allow_authenticated'],
            'DELETE' => ['confirm'],
            default => abort(405),
        };
        $asset = CdnAssetSelection::from(Arr::only($input, CdnAssetSelection::FIELDS));
        abort_if($asset === null || array_diff(array_keys($input), [...CdnAssetSelection::FIELDS, ...$options]) !== []
            || (! $reading && ($input['confirm'] ?? null) !== true), 422);
        abort_unless($access->allowsManagement($asset, $actor), 404);

        if ($reading) {
            $policy = $access->policy($asset);
            abort_if($policy === null, 404);

            return $this->result(['policy' => $policy]);
        }

        return DB::connection('AuthConnection')->transaction(function () use ($access, $asset, $actor, $input, $method): JsonResponse {
            abort_if($access->policy($asset, lock: true) === null || ! $access->allowsManagement($asset, $actor), 404);
            if ($method === 'DELETE') {
                $access->revoke($asset);

                return $this->result(['status' => 'revoked']);
            }

            $grants = $input['grant_accounts'] ?? null;
            $allowAuthenticated = $input['allow_authenticated'] ?? null;
            abort_unless(CdnContentAccess::validGrants($grants) && is_bool($allowAuthenticated)
                && $access->publish($asset, $grants, $allowAuthenticated), 422);

            return $this->result(['status' => 'updated', 'policy' => $access->policy($asset)]);
        }, 3);
    }

    private function command(Request $request): array
    {
        abort_unless($request->isJson() && $request->query() === [] && strlen($request->getContent()) <= 8192, 422);
        try {
            $document = json_decode($request->getContent(), true, 5, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            abort(422);
        }
        abort_unless(is_array($document) && ! array_is_list($document), 422);

        return $document;
    }

    private function result(array $document): JsonResponse
    {
        return response()->json($document, 200, ['Cache-Control' => 'no-store']);
    }
}
