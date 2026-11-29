<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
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
}
