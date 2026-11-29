<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Http\Requests\v1\AttachableDataStoreRequest;
use App\Http\Requests\v1\AttachableDataUpdateRequest;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\Server;
use App\Models\Authentication\TemporarilyAttachedData;
use App\Services\AttachmentAccess;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;

class AttachableDataController extends Controller
{
    public function __construct(private AttachmentAccess $access) {}

    public function index(Request $request): JsonResponse
    {
        $this->requireMethod($request, 'GET', 'HEAD');
        $caller = $this->access->caller($request);
        $myCapabilities = CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'attachable-data');

        return response()->json([
            'feature' => 'attachable-data',
            'version' => 'v1',
            'capabilities' => $myCapabilities,
            'permissions' => ['can_manage' => $this->access->canManage($caller)],
            'attachable_data' => $this->access->definitions($caller, metadata: true)
                ->with(['states', 'authenticationProvider', 'approvalEntity'])
                ->orderBy('AttachableDataName')
                ->get(),
        ]);
    }

    public function store(AttachableDataStoreRequest $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $this->normalizeAttachableDataPayload($request->validated());
        if (Str::startsWith(Str::ascii(Str::lower(trim($validated['AttachableDataName']))), AttachableData::RESERVED_PREFIXES)) {
            throw ValidationException::withMessages(['AttachableDataName' => 'This name is reserved.']);
        }

        $attachableData = AttachableData::query()->create($validated);

        return response()->json([
            'status' => 'created',
            'attachable_data' => $attachableData->load(['states', 'authenticationProvider', 'approvalEntity']),
        ], 201);
    }

    public function createType(AttachableDataStoreRequest $request): JsonResponse
    {
        return $this->store($request);
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $this->requireMethod($request, 'GET', 'HEAD');
        $caller = $this->access->caller($request);
        $canManage = $this->access->canManage($caller);
        $attachableData = $this->access->definitions($caller, metadata: true)
            ->with(['states', 'authenticationProvider', 'approvalEntity'])
            ->findOrFail($id);

        return response()->json([
            'attachable_data' => $attachableData,
            'permissions' => [
                'can_manage' => $canManage,
                'can_attach' => $canManage && $this->access->allowChange($attachableData, 'Create'),
                'can_update_value' => $canManage && $this->access->allowChange($attachableData, 'Update'),
                'can_detach' => $canManage && $this->access->allowChange($attachableData, 'Delete'),
            ],
            'attached_data' => $this->visibleAttachments($attachableData->attachedData()->getQuery(), $caller),
            'temporary_attached_data' => $this->visibleAttachments($attachableData->temporarilyAttachedData()->getQuery(), $caller),
        ]);
    }

    public function lookup(Request $request): JsonResponse
    {
        $attachableDataName = $request->string('AttachableDataName')->toString();

        if ($attachableDataName === '') {
            return $this->index($request);
        }

        return $this->show($request, $attachableDataName);
    }

    public function update(AttachableDataUpdateRequest $request, ?string $id = null): JsonResponse
    {
        $this->authorizeWrite($request, 'PUT', 'PATCH');
        $id ??= $request->validated('AttachableDataName');
        if ($id === null) {
            throw ValidationException::withMessages(['AttachableDataName' => 'The attachment type name is required.']);
        }

        $attachableData = AttachableData::query()->generic()->findOrFail($id);
        $validated = $this->normalizeAttachableDataPayload($request->safe()->except('AttachableDataName'));

        $attachableData->fill($validated)->save();

        return response()->json([
            'status' => 'updated',
            'attachable_data' => $attachableData->refresh()->load(['states', 'authenticationProvider', 'approvalEntity']),
        ]);
    }

    public function updateType(AttachableDataUpdateRequest $request, ?string $id = null): JsonResponse
    {
        return $this->update($request, $id);
    }

    public function destroy(Request $request, ?string $id = null): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $id ??= $request->validate(['AttachableDataName' => ['required', 'string', 'max:64']])['AttachableDataName'];
        $attachableData = AttachableData::query()->generic()->findOrFail($id);
        $attachableData->delete();

        return response()->json([
            'status' => 'deleted',
        ]);
    }

    public function deleteType(Request $request, ?string $id = null): JsonResponse
    {
        return $this->destroy($request, $id);
    }

    public function attach(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $request->validate($this->attachmentTargetRules() + [
            'AttachedData' => ['required', 'string', 'max:65535'],
            'bIsPrimary' => ['sometimes', 'boolean'],
        ]);

        $attachedData = $this->withValidTarget($validated, function (array $identity, AttachableData $definition) use ($validated) {
            $action = AttachedData::query()->where($identity)->exists() ? 'Update' : 'Create';
            $this->authorizeValueChange($definition, $action);
            $this->access->validateValue($definition, $identity, 'AttachedData', $validated['AttachedData']);

            return AttachedData::query()->updateOrCreate($identity, [
                'AttachedData' => $validated['AttachedData'],
                'bIsPrimary' => $validated['bIsPrimary'] ?? false,
            ]);
        });

        return response()->json([
            'status' => 'attached',
            'attached_data' => $attachedData,
        ], 201);
    }

    public function detach(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $validated = $request->validate($this->attachmentTargetRules());

        $deleted = $this->withValidTarget($validated, function (array $identity, AttachableData $definition): int {
            $this->authorizeValueChange($definition, 'Delete');

            return AttachedData::query()->where($identity)->delete();
        });

        return response()->json([
            'status' => $deleted > 0 ? 'detached' : 'not_found',
        ], $deleted > 0 ? 200 : 404);
    }

    public function attachTemporary(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $request->validate($this->attachmentTargetRules() + [
            'TemporarilyAttachedData' => ['required', 'string', 'max:65535'],
            'ExpiresAt' => ['nullable', 'date', 'after:now'],
        ]);

        $temporaryAttachedData = $this->withValidTarget($validated, function (array $identity, AttachableData $definition) use ($validated) {
            $this->authorizeValueChange($definition, 'Create');
            $this->access->validateValue($definition, $identity, 'TemporarilyAttachedData', $validated['TemporarilyAttachedData']);

            return TemporarilyAttachedData::query()->create($identity + $validated);
        });

        return response()->json([
            'status' => 'temporarily_attached',
            'temporary_attached_data' => $temporaryAttachedData,
        ], 201);
    }

    public function lookupTemporary(Request $request): JsonResponse
    {
        $this->requireMethod($request, 'GET', 'HEAD');
        $filters = $request->validate([
            'AttachedOnIdentifier' => ['sometimes', 'string', 'max:36'],
            'AttachedOn' => ['sometimes', 'string', Rule::enum(AttachmentTarget::class)->except(AttachmentTarget::AuthenticationProvider)],
            'AttachedDataType' => ['sometimes', 'string', 'max:64'],
        ]);

        return response()->json([
            'temporary_attached_data' => $this->visibleAttachments(TemporarilyAttachedData::query()->where($filters), $this->access->caller($request)),
        ]);
    }

    public function updateTemporary(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'PUT', 'PATCH');
        $validated = $request->validate([
            'TemporarilyAttachedDataIdentifier' => ['required', 'ulid'],
            'TemporarilyAttachedData' => ['sometimes', 'string', 'max:65535'],
            'ExpiresAt' => ['nullable', 'date', 'after:now'],
        ]);

        $temporaryAttachment = TemporarilyAttachedData::query()->findOrFail($validated['TemporarilyAttachedDataIdentifier']);
        $temporaryAttachedData = $this->attachmentTransaction($temporaryAttachment->getAttributes(), function () use ($temporaryAttachment, $validated) {
            $temporaryAttachedData = $this->lockedTemporaryAttachmentQuery($temporaryAttachment)->firstOrFail();
            $identity = $temporaryAttachedData->only(['AttachedOn', 'AttachedOnIdentifier', 'AttachedDataType']);
            $definition = $this->lockValidTarget($identity);
            $this->authorizeValueChange($definition, 'Update');
            $this->access->validateValue($definition, $identity, 'TemporarilyAttachedData',
                $validated['TemporarilyAttachedData'] ?? $temporaryAttachedData->TemporarilyAttachedData, $temporaryAttachedData->getKey());
            $temporaryAttachedData->update(Arr::except($validated, 'TemporarilyAttachedDataIdentifier'));

            return $temporaryAttachedData->refresh();
        });

        return response()->json([
            'status' => 'updated',
            'temporary_attached_data' => $temporaryAttachedData,
        ]);
    }

    public function detachTemporary(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $validated = $request->validate([
            'TemporarilyAttachedDataIdentifier' => ['required', 'ulid'],
        ]);

        $temporaryAttachment = TemporarilyAttachedData::query()->find($validated['TemporarilyAttachedDataIdentifier']);
        $deleted = $temporaryAttachment !== null && $this->attachmentTransaction($temporaryAttachment->getAttributes(), function () use ($temporaryAttachment): bool {
            $temporaryAttachedData = $this->lockedTemporaryAttachmentQuery($temporaryAttachment)->first();

            if (! $temporaryAttachedData) {
                return false;
            }

            $this->authorizeValueChange($this->lockValidTarget($temporaryAttachedData->getAttributes()), 'Delete');

            return $temporaryAttachedData->delete();
        });

        return response()->json([
            'status' => $deleted ? 'detached' : 'not_found',
        ], $deleted ? 200 : 404);
    }

    public function createData(Request $request): JsonResponse
    {
        return $this->attach($request);
    }

    public function updateData(Request $request): JsonResponse
    {
        return $this->updateTemporary($request);
    }

    public function deleteData(Request $request): JsonResponse
    {
        return $this->detach($request);
    }

    private function requireMethod(Request $request, string ...$methods): void
    {
        if (! in_array($request->method(), $methods, true)) {
            throw new MethodNotAllowedHttpException($methods);
        }
    }

    private function authorizeWrite(Request $request, string ...$methods): void
    {
        $this->requireMethod($request, ...$methods);
        abort_unless($this->access->canManage($this->access->caller($request)), 403);
    }

    private function authorizeValueChange(AttachableData $definition, string $action): void
    {
        abort_unless($this->access->allowChange($definition, $action), 403, 'This operation requires the attachment verification workflow.');
    }

    private function visibleAttachments(Builder $attachments, array $caller): Collection
    {
        $canManage = $this->access->canManage($caller);
        $temporary = $attachments->getModel() instanceof TemporarilyAttachedData;
        if ($temporary && ! $canManage) {
            return collect();
        }
        if ($temporary) {
            $attachments->where(fn (Builder $query) => $query->whereNull('ExpiresAt')->orWhere('ExpiresAt', '>', now()));
        }

        $values = $attachments->where(function (Builder $query) use ($temporary, $caller, $canManage): void {
            foreach (AttachmentTarget::cases() as $target) {
                if ((! $canManage && $target === AttachmentTarget::Server)
                    || ($temporary && $target === AttachmentTarget::AuthenticationProvider)) {
                    continue;
                }

                $query->orWhere(function (Builder $query) use ($target, $caller): void {
                    $entities = $target->authQuery();

                    $this->access->restrictTarget($query, $target, $caller)->where('AttachedOn', $target->value)
                        ->whereIn('AttachedOnIdentifier', $entities->select($entities->getModel()->getQualifiedKeyName()))
                        ->whereHas('attachableData', fn (Builder $definitions) => $this->access->allowExecute($this->access->restrictDefinitions($definitions, $caller)->forTarget($target)));
                });
            }
        })->get();

        if (! $canManage) {
            return $values;
        }

        $registeredServers = $values->where('AttachedOn', AttachmentTarget::Server->value)
            ->pluck('AttachedOnIdentifier')->unique()->chunk(500)
            ->flatMap(fn (Collection $identifiers) => Server::query()->where('bIsActive', true)->whereKey($identifiers->all())
                ->pluck((new Server)->getKeyName()))
            ->map(fn (string $identifier): string => strtolower($identifier))
            ->flip();

        return $values->filter(fn (AttachedData|TemporarilyAttachedData $attachment) => $attachment->AttachedOn !== AttachmentTarget::Server->value || $registeredServers->has(strtolower($attachment->AttachedOnIdentifier)))->values();
    }

    private function attachmentTargetRules(): array
    {
        return [
            'AttachedOnIdentifier' => ['required', 'string', 'max:36'],
            'AttachedOn' => ['required', 'string', Rule::enum(AttachmentTarget::class)->except(AttachmentTarget::AuthenticationProvider)],
            'AttachedDataType' => ['required', 'string', Rule::exists(AttachableData::class, 'AttachableDataName')],
        ];
    }

    private function withValidTarget(array $data, Closure $action): mixed
    {
        $identity = Arr::only($data, ['AttachedOnIdentifier', 'AttachedOn', 'AttachedDataType']);
        if ($identity['AttachedOn'] === AttachmentTarget::Server->value) {
            $identity['AttachedOnIdentifier'] = strtolower($identity['AttachedOnIdentifier']);
        }

        return $this->attachmentTransaction($identity, function () use ($identity, $action) {
            return $action($identity, $this->lockValidTarget($identity));
        });
    }

    private function attachmentTransaction(array $identity, Closure $action): mixed
    {
        $write = fn () => (new AttachableData)->getConnection()->transaction($action, 3);

        if ($identity['AttachedOn'] !== AttachmentTarget::Server->value) {
            return $write();
        }

        return (new Server)->getConnection()->transaction(function () use ($identity, $write) {
            Server::query()->where('bIsActive', true)->lockForUpdate()->findOrFail($identity['AttachedOnIdentifier']);

            return $write();
        });
    }

    private function lockedTemporaryAttachmentQuery(TemporarilyAttachedData $attachment): Builder
    {
        return TemporarilyAttachedData::query()->whereKey($attachment->getKey())
            ->where($attachment->only(['AttachedOn', 'AttachedOnIdentifier', 'AttachedDataType']))
            ->lockForUpdate();
    }

    private function lockValidTarget(array $attachment): AttachableData
    {
        $definition = AttachableData::query()->generic()->lockForUpdate()->findOrFail($attachment['AttachedDataType']);
        $target = AttachmentTarget::tryFrom($attachment['AttachedOn']);

        if (! $target || ! $definition->allowsTarget($target)) {
            throw ValidationException::withMessages(['AttachedOn' => 'This attachment type does not allow the selected target.']);
        }

        $target->authQuery()->lockForUpdate()->findOrFail($attachment['AttachedOnIdentifier']);

        return $definition;
    }

    /**
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function normalizeAttachableDataPayload(array $validated): array
    {
        foreach (['AttachableForType', 'AuthenticationAndOrApprovalOn', 'AttachmentPossibility'] as $setField) {
            if (isset($validated[$setField]) && is_array($validated[$setField])) {
                $validated[$setField] = implode(',', $validated[$setField]);
            }
        }

        if (isset($validated['bIsUnique'])) {
            $validated['bIsUnique'] = (bool) $validated['bIsUnique'];
        }

        if (isset($validated['bCanHaveMultiple'])) {
            $validated['bCanHaveMultiple'] = (bool) $validated['bCanHaveMultiple'];
        }

        if (isset($validated['bInvertSafeList'])) {
            $validated['bInvertSafeList'] = (bool) $validated['bInvertSafeList'];
        }

        if (isset($validated['bUseSafeList'])) {
            $validated['bUseSafeList'] = (bool) $validated['bUseSafeList'];
        }

        return $validated;
    }
}
