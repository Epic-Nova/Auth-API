<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authentication\Account;
use App\Models\Authentication\AccountNote;
use App\Models\Authentication\AttachmentTarget;
use App\Services\AttachmentAccess;
use App\Services\FieldAccess;
use App\Traits\LoginTokenTrait;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;

class AccountController extends Controller
{
    use LoginTokenTrait;

    public function __construct(private AttachmentAccess $attachments) {}

    /**
     * Matches: GET /api/v1/account
     * Returns its own self-describing capabilities registry matrix dynamically.
     */
    public function index(): JsonResponse
    {
        $myCapabilities = CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'accounts');

        return response()->json([
            'feature' => 'account',
            'version' => 'v1',
            'capabilities' => $myCapabilities,
        ]);
    }

    /**
     * Matches: GET /api/v1/account/lookup
     */
    public function lookup(Request $request): JsonResponse
    {
        $accountIdentifier = $request->query('account_identifier');

        if (! $accountIdentifier) {
            return response()->json([
                'error' => 'account_identifier query parameter is required',
            ], 422);
        }

        $account = Account::query()
            ->with('profile')
            ->where('AccountIdentifier', $accountIdentifier)
            ->first();

        if (! $account) {
            return response()->json([
                'error' => 'Account not found',
            ], 404);
        }

        return response()->json([
            'status' => 'success',
            'account' => [
                'Identifier' => $account->getKey(),
                'identifier' => $account->AccountIdentifier,
                'profile_identifier' => $account->profile?->ProfileIdentifier,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/account/{id}
     */
    public function list(Request $request): JsonResponse
    {
        $pagination = $request->validate([
            'page' => ['sometimes', 'integer', 'min:1', 'max:1000'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:50'],
        ]);
        $accounts = Account::query()->whereHas('authenticatable', fn (Builder $query) => $query->where('AuthenticatableType', 'Account'))
            ->with('profile')->orderBy('AccountIdentifier')
            ->paginate($pagination['per_page'] ?? 20, ['*'], 'page', $pagination['page'] ?? 1);

        return response()->json([
            'data' => $accounts->getCollection()->map(fn (Account $account): array => [
                'Identifier' => $account->getKey(),
                'identifier' => $account->getKey(),
                'profile_identifier' => $account->profile?->getKey(),
                'profile_name' => $account->profile?->ProfileName,
                'closed_at' => $account->ClosedAt?->toISOString(),
            ]),
            'pagination' => ['page' => $accounts->currentPage(), 'per_page' => $accounts->perPage(), 'total' => $accounts->total()],
        ], 200, ['Cache-Control' => 'no-store']);
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $caller = $this->attachments->caller($request);
        $filter = function ($rows) use ($caller): void {
            $query = $rows->getQuery();
            $this->attachments->restrictTarget($query, AttachmentTarget::Account, $caller)
                ->whereHas('attachableData', fn (Builder $definition) => $this->attachments->allowExecute($this->attachments->restrictDefinitions($definition, $caller)));
        };
        $account = Account::query()
            ->with(['profile', 'notes', 'authenticationProviders', 'attachedData' => $filter])
            ->where('AccountIdentifier', $id)
            ->first();

        if (! $account) {
            return response()->json([
                'error' => 'Account not found',
            ], 404);
        }

        $account->setRelation('temporarilyAttachedData', collect());

        return response()->json([
            'status' => 'success',
            'account' => ['Identifier' => $account->getKey()] + $account->toArray(),
        ]);
    }

    /**
     * Matches: POST /api/v1/account
     */
    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'authenticatable_identifier' => 'required|string',
        ]);

        $account = Account::query()->create([
            'AccountIdentifier' => Str::uuid(),
            'AccountIdentifier' => $validated['authenticatable_identifier'],
        ]);

        return response()->json([
            'status' => 'created',
            'account' => $account->load(['profile', 'notes']),
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/account/{id}
     */
    #[FieldAccess('ClosedAt', 'WX')]
    #[FieldAccess('PurgeAfter', 'WX')]
    public function update(Request $request, string $id): JsonResponse
    {
        $account = Account::query()->where('AccountIdentifier', $id)->first();

        if (! $account) {
            return response()->json(['error' => 'Account not found'], 404);
        }

        $validated = $request->validate([
            'ClosedAt' => 'nullable|date',
            'PurgeAfter' => 'nullable|date',
        ]);

        $account->update($validated);

        return response()->json([
            'status' => 'updated',
            'account' => $account,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/account/{id}
     */
    public function destroy(string $id): JsonResponse
    {
        $account = Account::query()->where('AccountIdentifier', $id)->first();

        if (! $account) {
            return response()->json(['error' => 'Account not found'], 404);
        }

        $account->delete();

        return response()->json([
            'status' => 'deleted',
        ]);
    }

    /**
     * Matches: GET /api/v1/account/lookup-note
     */
    public function lookupNote(Request $request): JsonResponse
    {
        $noteIdentifier = $request->query('note_identifier');

        if (! $noteIdentifier) {
            return response()->json([
                'error' => 'note_identifier query parameter is required',
            ], 422);
        }

        $note = AccountNote::query()
            ->where('AccountNoteIdentifier', $noteIdentifier)
            ->first();

        if (! $note) {
            return response()->json(['error' => 'Note not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'note' => [
                'identifier' => $note->AccountNoteIdentifier,
                'account_identifier' => $note->AccountIdentifier,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/account/list-notes
     */
    public function listNotes(Request $request): JsonResponse
    {
        $accountIdentifier = $request->query('account_identifier');

        if (! $accountIdentifier) {
            return response()->json([
                'error' => 'account_identifier query parameter is required',
            ], 422);
        }

        $notes = AccountNote::query()
            ->where('AccountIdentifier', $accountIdentifier)
            ->get();

        return response()->json([
            'status' => 'success',
            'notes' => $notes,
        ]);
    }

    /**
     * Matches: POST /api/v1/account/create-note
     */
    public function createNote(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'account_identifier' => ['required', 'uuid', Rule::exists(Account::class, 'AccountIdentifier')->whereNull('DeletedAt')],
            'note' => ['required', 'string', 'max:16384'],
        ]);

        $note = AccountNote::query()->create([
            'AccountNoteIdentifier' => (string) Str::ulid(),
            'AccountIdentifier' => $validated['account_identifier'],
            'Note' => $validated['note'],
        ]);

        return response()->json([
            'status' => 'created',
            'note' => $note,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/account/update-note
     */
    public function updateNote(Request $request): JsonResponse
    {
        $noteIdentifier = $request->input('note_identifier');

        if (! $noteIdentifier) {
            return response()->json(['error' => 'note_identifier is required'], 422);
        }

        $note = AccountNote::query()->where('AccountNoteIdentifier', $noteIdentifier)->first();

        if (! $note) {
            return response()->json(['error' => 'Note not found'], 404);
        }

        $validated = $request->validate([
            'note' => ['required', 'string', 'max:16384'],
        ]);

        $note->update(['Note' => $validated['note']]);

        return response()->json([
            'status' => 'updated',
            'note' => $note,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/account/delete-note
     */
    public function deleteNote(Request $request): JsonResponse
    {
        $noteIdentifier = $request->input('note_identifier');

        if (! $noteIdentifier) {
            return response()->json(['error' => 'note_identifier is required'], 422);
        }

        $note = AccountNote::query()->where('AccountNoteIdentifier', $noteIdentifier)->first();

        if (! $note) {
            return response()->json(['error' => 'Note not found'], 404);
        }

        $note->delete();

        return response()->json(['status' => 'deleted']);
    }
}
