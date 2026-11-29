<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\BannedAuthenticatableAppeal;
use App\Models\Authorisation\BannedAuthenticatableEvidence;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;

class BanController extends Controller
{
    private const array BAN_TYPES = ['Permanent', 'Temporary', 'PermanentWithAppeal', 'TemporaryWithAppeal', 'Shadow'];

    private const array APPEAL_STATES = ['Pending', 'Approved', 'Denied'];

    public function index(Request $request): JsonResponse
    {
        return response()->json([
            'feature' => 'bans',
            'version' => 'v1',
            'capabilities' => CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'bans'),
            'bans' => $this->findBans($request),
        ]);
    }

    public function list(Request $request): JsonResponse
    {
        return response()->json(['status' => 'success', 'bans' => $this->findBans($request)]);
    }

    private function findBans(Request $request): Collection
    {
        $filter = $request->validate(['authenticatable_identifier' => ['sometimes', 'required', 'uuid']]);

        return BannedAuthenticatable::query()
            ->with(['bannedIn', 'appeals', 'evidences'])
            ->when(isset($filter['authenticatable_identifier']), fn ($query) => $query
                ->where('BannedAuthenticatable', $filter['authenticatable_identifier']))
            ->orderByDesc('BannedAt')
            ->get();
    }

    public function lookup(Request $request): JsonResponse
    {
        $input = $request->validate(['ban_identifier' => ['required', 'uuid']]);
        $ban = BannedAuthenticatable::query()->findOrFail($input['ban_identifier']);

        return response()->json([
            'status' => 'success',
            'ban' => ['identifier' => $ban->getKey(), 'authenticatable_identifier' => $ban->BannedAuthenticatable],
        ]);
    }

    public function show(string $id): JsonResponse
    {
        $ban = BannedAuthenticatable::query()->with(['bannedIn', 'appeals', 'evidences'])->findOrFail($id);

        return response()->json(['status' => 'success', 'ban' => $ban]);
    }

    public function store(Request $request): JsonResponse
    {
        $input = $request->validate([
            'authenticatable_identifier' => ['required', 'uuid'],
            'ban_reason' => ['required', 'string', 'max:4000'],
            'ban_type' => ['sometimes', 'required', Rule::in(self::BAN_TYPES)],
            'ban_expires' => ['nullable', 'date', 'after:now'],
        ]);
        $actor = $this->actor($request);
        $subject = $input['authenticatable_identifier'];
        if (! Authenticatable::query()->whereKey($subject)->exists()) {
            throw ValidationException::withMessages(['authenticatable_identifier' => 'The selected identity does not exist.']);
        }
        $expires = isset($input['ban_expires']) ? Carbon::parse($input['ban_expires'])->utc() : null;
        $type = $input['ban_type'] ?? ($expires === null ? 'Permanent' : 'Temporary');
        $this->requireConsistentExpiry($type, $expires);
        $ban = BannedAuthenticatable::query()->create([
            'BanIdentifier' => (string) Str::uuid(),
            'BannedAuthenticatable' => $subject,
            'BannedBy' => $actor,
            'BanReason' => $input['ban_reason'],
            'BanType' => $type,
            'BanStatus' => 'Active',
            'BannedAt' => now(),
            'BanExpires' => $expires,
            'UpdatedAt' => now(),
        ]);

        return response()->json(['status' => 'created', 'ban' => $ban], 201);
    }

    public function update(Request $request, string $id): JsonResponse
    {
        $input = $request->validate([
            'ban_reason' => ['sometimes', 'required', 'string', 'max:4000'],
            'ban_type' => ['sometimes', 'required', Rule::in(self::BAN_TYPES)],
            'ban_status' => ['sometimes', 'required', Rule::in(['Active', 'Expired'])],
            'ban_expires' => ['sometimes', 'nullable', 'date', 'after:now'],
        ]);
        $ban = $this->transaction(function () use ($input, $id) {
            $ban = BannedAuthenticatable::query()->lockForUpdate()->findOrFail($id);
            $expires = $ban->BanExpires;
            if (array_key_exists('ban_expires', $input)) {
                $expires = $input['ban_expires'] === null ? null : Carbon::parse($input['ban_expires'])->utc();
            }
            $type = $input['ban_type'] ?? $ban->BanType;
            $status = $input['ban_status'] ?? $ban->BanStatus;
            $this->requireConsistentExpiry($type, $expires);
            if (($input['ban_status'] ?? null) === 'Active' && $expires !== null && now()->greaterThanOrEqualTo($expires)) {
                throw ValidationException::withMessages(['ban_expires' => 'Set a future expiration before reactivating this ban.']);
            }
            if ($status === 'Active' && $ban->appeals()->where('BanAppealStatus', 'Pending')->exists()) {
                $status = 'Appealed';
            }
            $ban->fill([
                'BanReason' => $input['ban_reason'] ?? $ban->BanReason,
                'BanType' => $type,
                'BanStatus' => $status,
                'BanExpires' => $expires,
                'UpdatedAt' => now(),
            ])->save();

            return $ban;
        });

        return response()->json(['status' => 'updated', 'ban' => $ban]);
    }

    public function destroy(string $id): JsonResponse
    {
        BannedAuthenticatable::query()->findOrFail($id)->delete();

        return response()->json(['status' => 'deleted']);
    }

    public function indexAppeals(Request $request): JsonResponse
    {
        return $this->listAppeal($request);
    }

    public function listAppeal(Request $request): JsonResponse
    {
        $input = $request->validate(['ban_identifier' => ['required', 'uuid']]);
        $appeals = BannedAuthenticatableAppeal::query()
            ->where('BanIdentifier', $input['ban_identifier'])->orderByDesc('CreatedAt')->get();

        return response()->json(['status' => 'success', 'appeals' => $appeals]);
    }

    public function lookupAppeal(Request $request): JsonResponse
    {
        $input = $request->validate(['appeal_identifier' => ['required', 'ulid']]);
        $appeal = BannedAuthenticatableAppeal::query()->findOrFail($input['appeal_identifier']);

        return response()->json(['status' => 'success', 'appeal' => $appeal]);
    }

    public function createAppeal(Request $request): JsonResponse
    {
        $input = $request->validate([
            'ban_identifier' => ['required', 'uuid'],
            'appeal_reason' => ['required', 'string', 'max:4000'],
        ]);
        $appeal = $this->transaction(function () use ($input) {
            $ban = BannedAuthenticatable::query()->lockForUpdate()->findOrFail($input['ban_identifier']);
            if (! in_array($ban->BanType, ['PermanentWithAppeal', 'TemporaryWithAppeal'], true)
                || $ban->BanStatus !== 'Active' || $ban->BanExpires?->isPast()) {
                throw ValidationException::withMessages(['ban_identifier' => 'This ban cannot accept a new appeal.']);
            }
            $appeal = $ban->appeals()->create([
                'BannedAuthenticatableAppealIdentifier' => (string) Str::ulid(),
                'Appeal' => $input['appeal_reason'],
                'BanAppealStatus' => 'Pending',
                'BanAppealDate' => now(),
                'CreatedAt' => now(),
            ]);
            $ban->update(['BanStatus' => 'Appealed', 'UpdatedAt' => now()]);

            return $appeal;
        });

        return response()->json(['status' => 'created', 'appeal' => $appeal], 201);
    }

    public function updateAppeal(Request $request): JsonResponse
    {
        $input = $request->validate([
            'appeal_identifier' => ['required', 'ulid'],
            'appeal_reason' => ['sometimes', 'required', 'string', 'max:4000'],
            'appeal_status' => ['sometimes', 'required', Rule::in(self::APPEAL_STATES)],
            'decision_reason' => ['sometimes', 'required', 'string', 'max:4000'],
        ]);
        $actor = $this->actor($request);
        $appeal = $this->transaction(function () use ($input, $actor) {
            $id = $input['appeal_identifier'];
            $banId = BannedAuthenticatableAppeal::query()->findOrFail($id)->BanIdentifier;
            $ban = BannedAuthenticatable::query()->lockForUpdate()->findOrFail($banId);
            $appeal = $ban->appeals()->lockForUpdate()->findOrFail($id);
            if ($appeal->BanAppealStatus !== 'Pending') {
                throw ValidationException::withMessages(['appeal_identifier' => 'This appeal already has a decision.']);
            }
            $status = $input['appeal_status'] ?? 'Pending';
            $appeal->Appeal = $input['appeal_reason'] ?? $appeal->Appeal;
            if ($status !== 'Pending') {
                $appeal->fill([
                    'BanAppealStatus' => $status,
                    'BanAppealDecisionDate' => now(),
                    'BanAppealDecisionMadeBy' => $actor,
                    'BanAppealDecisionReason' => $input['decision_reason'] ?? null,
                ]);
                if ($ban->BanStatus === 'Appealed') {
                    $ban->update([
                        'BanStatus' => $status === 'Approved' || $ban->BanExpires?->isPast() ? 'Expired' : 'Active',
                        'UpdatedAt' => now(),
                    ]);
                }
            }
            $appeal->save();

            return $appeal;
        });

        return response()->json(['status' => 'updated', 'appeal' => $appeal]);
    }

    public function deleteAppeal(Request $request): JsonResponse
    {
        $input = $request->validate(['appeal_identifier' => ['required', 'ulid']]);
        $this->transaction(function () use ($input) {
            $id = $input['appeal_identifier'];
            $banId = BannedAuthenticatableAppeal::query()->findOrFail($id)->BanIdentifier;
            $ban = BannedAuthenticatable::query()->lockForUpdate()->findOrFail($banId);
            $appeal = $ban->appeals()->lockForUpdate()->findOrFail($id);
            if ($ban->BanStatus === 'Appealed' && $appeal->BanAppealStatus === 'Pending') {
                $ban->update(['BanStatus' => $ban->BanExpires?->isPast() ? 'Expired' : 'Active', 'UpdatedAt' => now()]);
            }
            $appeal->delete();
        });

        return response()->json(['status' => 'deleted']);
    }

    public function indexEvidences(Request $request): JsonResponse
    {
        return $this->listEvidence($request);
    }

    public function listEvidence(Request $request): JsonResponse
    {
        $input = $request->validate(['ban_identifier' => ['required', 'uuid']]);
        $evidences = BannedAuthenticatableEvidence::query()
            ->where('BanIdentifier', $input['ban_identifier'])->orderByDesc('CreatedAt')->get();

        return response()->json(['status' => 'success', 'evidences' => $evidences]);
    }

    public function lookupEvidence(Request $request): JsonResponse
    {
        $input = $request->validate(['evidence_identifier' => ['required', 'ulid']]);
        $evidence = BannedAuthenticatableEvidence::query()->findOrFail($input['evidence_identifier']);

        return response()->json(['status' => 'success', 'evidence' => $evidence]);
    }

    public function createEvidence(Request $request): JsonResponse
    {
        $input = $request->validate([
            'ban_identifier' => ['required', 'uuid'],
            'evidence_uri' => ['required', 'url:http,https', 'max:1024'],
        ]);
        $ban = BannedAuthenticatable::query()->findOrFail($input['ban_identifier']);
        $evidence = $ban->evidences()->create([
            'BannedAuthenticatableEvidenceIdentifier' => (string) Str::ulid(),
            'EvidenceURI' => $input['evidence_uri'],
            'CreatedAt' => now(),
        ]);

        return response()->json(['status' => 'created', 'evidence' => $evidence], 201);
    }

    public function updateEvidence(Request $request): JsonResponse
    {
        $input = $request->validate([
            'evidence_identifier' => ['required', 'ulid'],
            'evidence_uri' => ['required', 'url:http,https', 'max:1024'],
        ]);
        $evidence = BannedAuthenticatableEvidence::query()->findOrFail($input['evidence_identifier']);
        $evidence->update(['EvidenceURI' => $input['evidence_uri']]);

        return response()->json(['status' => 'updated', 'evidence' => $evidence]);
    }

    public function deleteEvidence(Request $request): JsonResponse
    {
        $input = $request->validate(['evidence_identifier' => ['required', 'ulid']]);
        BannedAuthenticatableEvidence::query()->findOrFail($input['evidence_identifier'])->delete();

        return response()->json(['status' => 'deleted']);
    }

    private function actor(Request $request): string
    {
        foreach ($request->attributes->get('bearer_payload', [])['sub'] ?? [] as $subject) {
            if (is_string($subject) && Str::startsWith($subject, 'authenticatable_id:')) {
                $identifier = Str::after($subject, 'authenticatable_id:');
                if (Str::isUuid($identifier)) {
                    return $identifier;
                }
            }
        }

        abort(403);
    }

    private function requireConsistentExpiry(string $type, mixed $expires): void
    {
        if ((Str::startsWith($type, 'Temporary') && $expires === null)
            || (Str::startsWith($type, 'Permanent') && $expires !== null)) {
            throw ValidationException::withMessages(['ban_expires' => 'Temporary bans require an expiration, permanent bans cannot have one.']);
        }
    }

    private function transaction(callable $operation): mixed
    {
        return DB::connection((new BannedAuthenticatable)->getConnectionName())->transaction($operation);
    }
}
