<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\Account;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\OAuthGrantAccess;
use App\Services\OAuthGrantCatalog;
use App\Services\OAuthGrantResources;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class OAuthGrantController extends Controller
{
    private const int LIMIT = 50;

    public function __construct(private OAuthGrantAccess $access) {}

    public function catalog(Request $request): JsonResponse
    {
        [$owner, $profile, $claims] = $this->actor($request);
        $input = $this->input($request, [
            'zone' => ['sometimes', 'string', 'in:network,personal'],
            'client_id' => ['sometimes', 'uuid'],
        ]);
        $zone = $input['zone'] ?? OAuthGrantCatalog::NETWORK;
        $available = $this->access->available($owner, $profile, $zone, $claims);
        $clients = $this->access->clients($available['scopes'], $input['client_id'] ?? null);

        return $this->response(OAuthGrantCatalog::document() + compact('zone', 'clients') + ['resources' => $available['resources']]);
    }

    public function requestGrant(Request $request): JsonResponse
    {
        [$owner, $profile, $claims] = $this->actor($request);
        $items = ['required', 'array', 'list', 'min:1', 'max:16'];
        $names = ['required', 'string', 'max:128', 'distinct:strict'];
        $input = $this->input($request, [
            'client_id' => ['required', 'uuid'],
            'zone' => ['required', 'string', 'in:network,personal'],
            'scopes' => $items, 'scopes.*' => $names,
            'permissions' => $items, 'permissions.*' => $names,
            'resources' => $items, 'resources.*' => ['required', 'array:type,id'],
            'resources.*.type' => ['required', 'string', 'regex:/\A[a-z][a-z-]{0,31}\z/'],
            'resources.*.id' => ['required', 'string', 'regex:'.OAuthGrantResources::ID],
        ]);
        [$grant, $revision] = $this->access->review($owner, $profile, $input, $claims);
        $id = (string) Str::uuid();
        $expires = now()->timestamp + 300;

        DB::connection('AuthConnection')->transaction(function () use ($owner, $profile, $claims, $id, $expires, $grant, $revision): void {
            abort_unless(Account::query()->whereNull('ClosedAt')->lockForUpdate()->find($owner), 403);
            $this->owned($owner)->where('ExpiresAt', '<=', now()->timestamp)->delete();
            abort_if($this->owned($owner)->whereIn('State', ['pending', 'approved'])->count() >= self::LIMIT, 409);
            $this->owned($owner)->insert([
                'RequestIdentifier' => $id,
                'AccountIdentifier' => $owner,
                'ProfileIdentifier' => $profile,
                'PortalClientIdentifier' => $claims['client_id'],
                'ContextRevision' => $this->access->context(),
                'ClientRevision' => $revision,
                'State' => 'pending',
                'ExpiresAt' => $expires,
                'Review' => json_encode($grant, JSON_THROW_ON_ERROR),
            ]);
        });

        return $this->response(['request_id' => $id, 'expires_at' => $this->iso($expires), 'grant' => $grant], 201);
    }

    public function decision(Request $request): JsonResponse
    {
        $input = $this->input($request, ['request_id' => ['required', 'uuid'], 'decision' => ['required', 'string', 'in:approve,deny']]);
        $approve = $input['decision'] === 'approve';
        [$owner, $profile, $claims] = $this->actor($request, $approve);
        abort_if($approve && ($claims['oauth_grant_request_id'] ?? null) !== $input['request_id'], 403);

        return DB::connection('AuthConnection')->transaction(function () use ($input, $approve, $owner, $profile, $claims): JsonResponse {
            $query = $this->owned($owner)->where('RequestIdentifier', $input['request_id']);
            $record = (clone $query)->lockForUpdate()->first();
            abort_if(! $record || $record->RequestIdentifier !== $input['request_id'] || $record->ProfileIdentifier !== $profile
                || $record->PortalClientIdentifier !== $claims['client_id'], 404);
            abort_if($record->State !== 'pending' || $record->ExpiresAt <= now()->timestamp, 409);
            $changes = ['State' => 'denied'];
            if ($approve) {
                $grant = json_decode($record->Review, true, flags: JSON_THROW_ON_ERROR);
                [$current, $revision] = $this->access->review($owner, $profile, $grant, $claims);
                abort_unless($record->ClientRevision === $revision && $grant == $current, 409);
                $changes = ['State' => 'approved', 'ExpiresAt' => now()->timestamp + 86400, 'GrantIdentifier' => (string) Str::uuid()];
            }
            abort_unless($query->where('State', 'pending')->where('ExpiresAt', '>', now()->timestamp)->update($changes) === 1, 409);

            return $this->response(['status' => $changes['State']] + ($approve ? ['grant_id' => $changes['GrantIdentifier']] : []));
        });
    }

    public function index(Request $request): JsonResponse
    {
        [$owner] = $this->actor($request);
        $this->input($request, []);
        $data = $this->owned($owner)->where('State', 'approved')->where('ExpiresAt', '>', now()->timestamp)
            ->orderByDesc('ExpiresAt')->limit(self::LIMIT)->get()->map(fn ($item) => [
                'id' => $item->GrantIdentifier, 'status' => 'approved', 'expires_at' => $this->iso($item->ExpiresAt),
                'grant' => json_decode($item->Review, true, flags: JSON_THROW_ON_ERROR),
            ]);

        return $this->response(compact('data'));
    }

    public function revoke(Request $request, string $id): JsonResponse
    {
        [$owner] = $this->actor($request);
        $this->input($request, []);
        $count = $this->owned($owner)->where('GrantIdentifier', $id)->where('State', 'approved')
            ->where('ExpiresAt', '>', now()->timestamp)->update(['State' => 'revoked', 'ExpiresAt' => now()->timestamp]);
        abort_unless($count === 1, 404);

        return $this->response(['status' => 'revoked']);
    }

    private function actor(Request $request, bool $approval = false): array
    {
        $claims = $request->attributes->get('bearer_payload', []);
        $allowed = ['iat', 'nbf', 'exp', 'iss', 'sub', 'aud', 'Scopes', 'jti', 'client_id', 'token_use', 'CurrentProfile', 'Roles', 'Permissions'];
        if ($approval) {
            $allowed[] = 'oauth_grant_request_id';
        }
        $owner = is_string($claims['sub'][0] ?? null) ? Str::after($claims['sub'][0], 'authenticatable_id:') : '';
        abort_unless(($claims['token_use'] ?? null) === ($approval ? PortalAccountAccess::APPROVAL_USE : PortalAccountAccess::USE)
            && ! array_diff(array_keys($claims), $allowed)
            && Str::isUuid($owner) && $claims['sub'] === ['authenticatable_id:'.$owner, 'account_id:'.$owner]
            && is_int($claims['iat'] ?? null) && $claims['iat'] <= now()->timestamp && $claims['iat'] >= now()->timestamp - 300, 403);

        return [$owner, $claims['CurrentProfile'] ?? null, $claims];
    }

    private function owned(string $owner): Builder
    {
        return DB::connection('AuthConnection')->table('OAuthGrants')
            ->where('AccountIdentifier', $owner)->where('ContextRevision', $this->access->context());
    }

    private function input(Request $request, array $rules): array
    {
        abort_if(array_diff(array_keys($request->all()), array_keys($rules))
            || (! $request->isMethod('GET') && $request->query() !== [])
            || ($request->isMethod('POST') && ! $request->isJson()), 422);

        return $request->validate($rules);
    }

    private function iso(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    private function response(array $body, int $status = 200): JsonResponse
    {
        return response()->json($body, $status, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }
}
