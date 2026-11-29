<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\EndpointSchemaPublication;
use App\Services\StorageCatalogClient;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

final class StorageCatalogController extends Controller
{
    public function status(Request $request, EndpointSchemaPublication $publication, StorageCatalogClient $storage): JsonResponse
    {
        $this->authorizeCatalog($request, $publication);
        abort_if($request->query() !== [], 422);

        return $this->respond($storage->status());
    }

    public function definition(Request $request, EndpointSchemaPublication $publication, StorageCatalogClient $storage): JsonResponse
    {
        $this->authorizeCatalog($request, $publication);
        abort_if(array_diff(array_keys($request->query()), ['application_id', 'item_id']) !== [], 422);
        $input = Validator::make($request->query(), [
            'application_id' => ['required', 'string', 'regex:'.StorageCatalogClient::UUID],
            'item_id' => ['required', 'string', 'regex:'.StorageCatalogClient::ITEM],
        ])->validate();

        return $this->respond($storage->definition($input['application_id'], $input['item_id']));
    }

    private function authorizeCatalog(Request $request, EndpointSchemaPublication $publication): void
    {
        abort_unless(($request->attributes->get('bearer_payload')['token_use'] ?? null) === PortalAccountAccess::USE, 403);
        abort_if($publication->storageDashboard() === null, 404);
    }

    private function respond(array $data): JsonResponse
    {
        return response()->json(['schema_version' => 1, 'data' => $data], 200,
            ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }
}
