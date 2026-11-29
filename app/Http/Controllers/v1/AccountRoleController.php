<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\Account;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Role;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;

final class AccountRoleController extends Controller
{
    public function __construct(private readonly NetworkApplicationOwnership $accounts) {}

    public function index(Request $request, string $id): JsonResponse
    {
        $this->authorizeEditor($request);
        $account = $this->account($id);

        return response()->json([
            'roles' => $account->authenticatable->roles()->orderBy('Roles.RoleIdentifier')->pluck('Roles.RoleIdentifier'),
            'available_roles' => Role::query()->orderBy('RoleIdentifier')->limit(128)->pluck('RoleIdentifier'),
        ])->header('Cache-Control', 'no-store');
    }

    public function store(Request $request, string $id): JsonResponse
    {
        $this->authorizeEditor($request);
        $role = $request->validate(['role_identifier' => ['required', 'string', 'max:255', Rule::exists(Role::class, 'RoleIdentifier')]])['role_identifier'];
        DB::connection('AuthConnection')->transaction(function () use ($id, $role): void {
            $account = $this->account($id, lock: true);
            AuthenticatableRoleReference::query()->firstOrCreate(
                ['AuthenticatableIdentifier' => $account->getKey(), 'RoleIdentifier' => $role],
                ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
            );
        }, 3);

        return response()->json(['role_identifier' => $role])->header('Cache-Control', 'no-store');
    }

    private function authorizeEditor(Request $request): void
    {
        abort_unless($this->accounts->verifiedAccountWithRole($request->attributes->get('bearer_payload', []), 'com.epicnova.roles.admin'), 403);
    }

    private function account(string $id, bool $lock = false): Account
    {
        return Account::query()->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn ($query) => $query->where('AuthenticatableType', 'Account'))
            ->when($lock, fn ($query) => $query->lockForUpdate())->findOrFail($id);
    }
}
