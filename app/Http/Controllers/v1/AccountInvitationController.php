<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\AccountInvitations;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class AccountInvitationController extends Controller
{
    public function __construct(private NetworkApplicationOwnership $access, private AccountInvitations $invitations) {}

    private function administrator(Request $request): string
    {
        $actor = $this->access->verifiedPlatformAdmin($request->attributes->get('bearer_payload', []));
        abort_unless($actor !== null, 403);

        return $actor->getKey();
    }

    public function index(Request $request): JsonResponse
    {
        $this->administrator($request);
        $input = $request->validate(['page' => ['sometimes', 'integer', 'min:1', 'max:10000']]);

        return response()->json($this->invitations->inventory((int) ($input['page'] ?? 1)))->header('Cache-Control', 'no-store');
    }

    public function store(Request $request): JsonResponse
    {
        $admin = $this->administrator($request);
        abort_unless($request->isJson() && ! $request->query->count(), 422);
        $input = $request->validate([
            'email' => ['required', 'string', 'email:rfc', 'max:254'],
            'roles' => ['present', 'array', 'list', 'max:16'], 'roles.*' => ['string', 'max:255', 'distinct:strict'],
            'replace' => ['sometimes', 'uuid'],
        ]);

        return response()->json($this->invitations->issue($admin, $input['email'], $input['roles'], $input['replace'] ?? null), 201)
            ->header('Cache-Control', 'private, no-store');
    }

    public function destroy(Request $request, string $id): JsonResponse
    {
        $this->administrator($request);
        $this->invitations->revoke($id);

        return response()->json(['revoked' => true])->header('Cache-Control', 'no-store');
    }
}
