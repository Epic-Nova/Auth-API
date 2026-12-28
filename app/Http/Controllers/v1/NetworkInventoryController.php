<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\StoreNetworkInventoryRequest;
use App\Services\NetworkApplicationOwnership;
use App\Services\NetworkInventory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class NetworkInventoryController extends Controller
{
    public function show(Request $request, NetworkApplicationOwnership $ownership, NetworkInventory $inventory, ?int $revision = null): JsonResponse
    {
        $payload = $request->attributes->get('bearer_payload');
        abort_unless(is_array($payload) && $ownership->verifiedPlatformAdmin($payload) !== null, 403);

        return response()->json($inventory->read($revision))->header('Cache-Control', 'private, no-store');
    }

    public function store(StoreNetworkInventoryRequest $request, NetworkInventory $inventory): JsonResponse
    {
        $data = $request->validated();
        $revision = $inventory->store($data['inventory'], $data['expected_revision'], $request->attributes->get('inventory_actor'));

        return response()->json($revision, 201)->header('Cache-Control', 'private, no-store');
    }
}
