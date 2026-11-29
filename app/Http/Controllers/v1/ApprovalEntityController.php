<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authentication\ApprovalEntity;
use App\Models\Authentication\ApprovalEntityData;
use App\Models\Authentication\Authenticatable;
use Closure;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;

class ApprovalEntityController extends Controller
{
    public const array REQUEST_TYPES = ['GET', 'POST', 'PUT', 'NewBrowserWindow'];

    /**
     * Matches: GET /api/v1/approval-entities
     */
    public function index(): JsonResponse
    {
        $myCapabilities = CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'approval-entities');

        $entities = ApprovalEntity::query()
            ->with(['parameters'])
            ->orderBy('ApprovalEntityIdentifier')
            ->get();

        return response()->json([
            'feature' => 'approval-entities',
            'version' => 'v1',
            'capabilities' => $myCapabilities,
            'approval_entities' => $entities,
        ]);
    }

    /**
     * Matches: GET /api/v1/approval-entities/lookup
     */
    public function lookup(Request $request): JsonResponse
    {
        $entityIdentifier = $request->query('entity_identifier');

        if (! $entityIdentifier) {
            return response()->json(['error' => 'entity_identifier query parameter is required'], 422);
        }

        $entity = ApprovalEntity::query()
            ->where('ApprovalEntityIdentifier', $entityIdentifier)
            ->first();

        if (! $entity) {
            return response()->json(['error' => 'Approval entity not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'entity' => [
                'identifier' => $entity->ApprovalEntityIdentifier,
                'api_url' => $entity->ApprovalEntityAPIURL,
                'request_type' => $entity->RequestType,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/approval-entities/list
     */
    public function list(Request $request): JsonResponse
    {
        $entities = ApprovalEntity::query()
            ->with(['parameters'])
            ->orderBy('ApprovalEntityIdentifier')
            ->get();

        return response()->json([
            'status' => 'success',
            'entities' => $entities,
        ]);
    }

    /**
     * Matches: GET /api/v1/approval-entities/{id}
     */
    public function show(string $id): JsonResponse
    {
        $entity = ApprovalEntity::query()
            ->with('parameters')
            ->where('ApprovalEntityIdentifier', $id)
            ->first();

        if (! $entity) {
            return response()->json(['error' => 'Approval entity not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'entity' => $entity,
        ]);
    }

    /**
     * Matches: POST /api/v1/approval-entities
     */
    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate($this->definitionRules());

        $entity = ApprovalEntity::query()->create([
            'ApprovalEntityIdentifier' => (string) Str::ulid(),
            'ApprovalEntityAPIURL' => $validated['entity_api_url'],
            'RequestType' => $validated['request_type'] ?? 'GET',
        ]);

        return response()->json([
            'status' => 'created',
            'entity' => $entity,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/approval-entities/{id}
     */
    public function update(Request $request, string $id): JsonResponse
    {
        $entity = ApprovalEntity::query()->where('ApprovalEntityIdentifier', $id)->first();

        if (! $entity) {
            return response()->json(['error' => 'Approval entity not found'], 404);
        }

        $validated = $request->validate($this->definitionRules(forUpdate: true));

        if (isset($validated['entity_api_url'])) {
            $entity->ApprovalEntityAPIURL = $validated['entity_api_url'];
        }
        if (isset($validated['request_type'])) {
            $entity->RequestType = $validated['request_type'];
        }

        $entity->save();

        return response()->json([
            'status' => 'updated',
            'entity' => $entity,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/approval-entities/{id}
     */
    public function destroy(string $id): JsonResponse
    {
        $entity = ApprovalEntity::query()->where('ApprovalEntityIdentifier', $id)->first();

        if (! $entity) {
            return response()->json(['error' => 'Approval entity not found'], 404);
        }

        $entity->delete();

        return response()->json(['status' => 'deleted']);
    }

    /**
     * Matches: GET /api/v1/approval-entities/list-data
     */
    public function listData(Request $request): JsonResponse
    {
        $authenticatableIdentifier = $request->query('authenticatable_identifier');
        $entityIdentifier = $request->query('entity_identifier');

        if (! $authenticatableIdentifier || ! $entityIdentifier) {
            return response()->json(['error' => 'authenticatable_identifier and entity_identifier query parameters are required'], 422);
        }

        $data = ApprovalEntityData::query()
            ->where('AuthenticatableIdentifier', $authenticatableIdentifier)
            ->where('ApprovalEntityIdentifier', $entityIdentifier)
            ->get();

        return response()->json([
            'status' => 'success',
            'data' => $data,
        ]);
    }

    /**
     * Matches: POST /api/v1/approval-entities/create-data
     */
    public function createData(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'authenticatable_identifier' => ['required', 'uuid', Rule::exists(Authenticatable::class, 'AuthenticatableIdentifier')->whereNull('DeletedAt')],
            'entity_identifier' => ['required', 'ulid', Rule::exists(ApprovalEntity::class, 'ApprovalEntityIdentifier')],
            'entity_data' => ['required', 'array', 'max:128'],
        ]);

        try {
            $entityData = ApprovalEntityData::query()->create([
                'ApprovalEntityDataIdentifier' => (string) Str::ulid(),
                'AuthenticatableIdentifier' => $validated['authenticatable_identifier'],
                'ApprovalEntityIdentifier' => $validated['entity_identifier'],
                'AuthenticatableData' => $this->encodedData($validated['entity_data']),
            ]);
        } catch (UniqueConstraintViolationException) {
            return response()->json(['error' => 'Approval data already exists for this identity and entity.'], 409);
        }

        return response()->json([
            'status' => 'created',
            'data' => $entityData,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/approval-entities/update-data
     */
    public function updateData(Request $request): JsonResponse
    {
        $dataId = $request->input('data_id');

        if (! $dataId) {
            return response()->json(['error' => 'data_id is required'], 422);
        }

        $entityData = ApprovalEntityData::query()->where('ApprovalEntityDataIdentifier', $dataId)->first();

        if (! $entityData) {
            return response()->json(['error' => 'Approval entity data not found'], 404);
        }

        $validated = $request->validate([
            'entity_data' => ['required', 'array', 'max:128'],
        ]);

        $entityData->AuthenticatableData = $this->encodedData($validated['entity_data']);
        $entityData->save();

        return response()->json([
            'status' => 'updated',
            'data' => $entityData,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/approval-entities/delete-data
     */
    public function deleteData(Request $request): JsonResponse
    {
        $dataId = $request->input('data_id');

        if (! $dataId) {
            return response()->json(['error' => 'data_id is required'], 422);
        }

        $entityData = ApprovalEntityData::query()->where('ApprovalEntityDataIdentifier', $dataId)->first();

        if (! $entityData) {
            return response()->json(['error' => 'Approval entity data not found'], 404);
        }

        $entityData->delete();

        return response()->json(['status' => 'deleted']);
    }

    private function definitionRules(bool $forUpdate = false): array
    {
        return [
            'entity_api_url' => [$forUpdate ? 'sometimes' : 'required', 'bail', 'string', 'max:255', 'url:https',
                static function (string $attribute, mixed $value, Closure $fail): void {
                    $parts = parse_url($value);
                    if (! is_array($parts) || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
                        $fail('Use an HTTPS API URL without embedded credentials or a fragment.');
                    }
                }],
            'request_type' => ['sometimes', Rule::in(self::REQUEST_TYPES)],
        ];
    }

    private function encodedData(array $data): string
    {
        $encoded = json_encode($data, JSON_THROW_ON_ERROR);
        abort_if(strlen($encoded) > 65_536, 422, 'Approval data is too large.');

        return $encoded;
    }
}
