<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Services\DeveloperAccess;
use App\Services\FieldAccess;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;

final class OAuthClientManagementController extends Controller
{
    private const array SETTINGS = [
        'name' => 'ClientName',
        'scopes' => 'AllowedScopes',
        'audiences' => 'AllowedAudiences',
        'ttl_seconds' => 'AccessTokenTtlSeconds',
        'active' => 'IsActive',
    ];

    public function index(Request $request): JsonResponse
    {
        $access = DeveloperAccess::resolve($request->attributes->get('bearer_payload', []));
        abort_unless($access, 403);
        $input = $request->validate([
            'page' => ['sometimes', 'integer', 'min:1', 'max:1000'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:50'],
            'search' => ['sometimes', 'string', 'max:128'],
        ]);
        $clients = $access->clients();
        if (isset($input['search'])) {
            $clients->where(fn ($query) => $query->whereLike('ClientName', '%'.$input['search'].'%')
                ->orWhere('OAuthClientIdentifier', $input['search']));
        }
        $page = $clients->orderBy('ClientName')
            ->paginate((int) ($input['per_page'] ?? 20), ['*'], 'page', (int) ($input['page'] ?? 1));

        return $this->json([
            'data' => $page->getCollection()->map(fn (OAuthClient $client) => $this->details($client))->all(),
            'pagination' => ['page' => $page->currentPage(), 'per_page' => $page->perPage(), 'total' => $page->total()],
        ]);
    }

    public function show(Request $request, string $client): JsonResponse
    {
        $access = DeveloperAccess::resolve($request->attributes->get('bearer_payload', []));
        abort_unless($access, 403);

        return $this->json(['client' => $this->details($access->clients()->findOrFail($client))]);
    }

    public function store(Request $request): JsonResponse
    {
        $access = DeveloperAccess::resolve($request->attributes->get('bearer_payload', []));
        abort_unless($access, 403);
        abort_unless($access->canDiscover('oauth-management.clients.create'), 403);
        $input = $request->validate($this->rules());
        $access->check($input);
        $identifier = (string) Str::uuid();
        try {
            $client = DB::connection('AuthConnection')->transaction(function () use ($input, $identifier, $access): OAuthClient {
                Authenticatable::query()->create([
                    'AuthenticatableIdentifier' => $identifier,
                    'AuthenticatableType' => 'Application',
                ]);

                return $access->clients()->create([
                    'OAuthClientIdentifier' => $identifier,
                    'ClientSecretHash' => Hash::make($input['client_secret']),
                    'IsActive' => true,
                ] + ($access->owner ? ['DeveloperOwnerId' => $access->owner] : []) + $this->settings($input));
            });
        } catch (UniqueConstraintViolationException) {
            abort(409, 'An OAuth client with this name already exists.');
        }

        return $this->json(['client' => $this->details($client)], 201);
    }

    #[FieldAccess('client_secret', 'WX')]
    #[FieldAccess('scopes', 'WX')]
    #[FieldAccess('audiences', 'WX')]
    #[FieldAccess('client.name', 'R')]
    #[FieldAccess('client.client_id', 'R')]
    #[FieldAccess('client', 'R')]
    public function update(Request $request, string $client): JsonResponse
    {
        $access = DeveloperAccess::resolve($request->attributes->get('bearer_payload', []));
        abort_unless($access, 403);
        $input = $request->validate($this->rules($client));
        try {
            $record = DB::connection('AuthConnection')->transaction(function () use ($client, $input, $access): OAuthClient {
                $record = $access->clients()->lockForUpdate()->findOrFail($client);
                $access->check($input, $record);
                $record->fill($this->settings($input));
                if (isset($input['client_secret'])) {
                    $record->ClientSecretHash = Hash::make($input['client_secret']);
                }
                $revoke = $record->isDirty(['ClientSecretHash', 'IsActive', 'AllowedScopes', 'AllowedAudiences']);
                $record->saveOrFail();
                if ($revoke) {
                    $this->revoke($client);
                }

                return $record;
            });
        } catch (UniqueConstraintViolationException) {
            abort(409, 'An OAuth client with this name already exists.');
        }

        return $this->json(['client' => $this->details($record)]);
    }

    public function destroy(Request $request, string $client): JsonResponse
    {
        $access = DeveloperAccess::resolve($request->attributes->get('bearer_payload', []));
        abort_unless($access, 403);
        DB::connection('AuthConnection')->transaction(function () use ($client, $access): void {
            $identity = Authenticatable::query()->where('AuthenticatableType', 'Application')->lockForUpdate()->find($client);
            $record = $access->clients()->lockForUpdate()->findOrFail($client);
            abort_if($record->isSyntheticProbe() || ! $access->canDiscover('oauth-management.clients.delete'), 403, 'Disable the dedicated status reporter instead.');
            $this->revoke($client);
            $record->delete();
            if ($identity && ! Server::query()->whereKey($client)->exists()) {
                $identity->delete();
            }
        });

        return $this->json(['status' => 'deleted']);
    }

    private function rules(?string $client = null): array
    {
        $required = $client === null ? 'required' : 'sometimes';
        $unique = Rule::unique(OAuthClient::class, 'ClientName');

        return [
            'name' => [$required, 'string', 'max:128', $client === null ? $unique : $unique->ignore($client, 'OAuthClientIdentifier')],
            'scopes' => [$required, 'array', 'list', 'min:1', 'max:64'],
            'scopes.*' => ['required', 'string', 'max:128', 'regex:/\A[A-Za-z0-9._:-]+\z/', 'distinct:strict'],
            'audiences' => [$required, 'array', 'list', 'min:1', 'max:64'],
            'audiences.*' => ['required', 'string', 'max:255', 'regex:/\A[\x21-\x7e]+\z/', 'distinct:strict'],
            'ttl_seconds' => [$required, 'integer', 'min:60', 'max:3600'],
            'active' => $client === null ? ['prohibited'] : ['sometimes', 'boolean'],
            'client_secret' => [$required, 'string', 'regex:/\A[\x21-\x7e]{32,72}\z/'],
        ];
    }

    private function settings(array $input): array
    {
        $settings = [];
        foreach (self::SETTINGS as $field => $column) {
            if (array_key_exists($field, $input)) {
                $settings[$column] = $input[$field];
            }
        }

        return $settings;
    }

    private function details(OAuthClient $client): array
    {
        return [
            'client_id' => $client->getKey(),
            'name' => $client->ClientName,
            'scopes' => $client->AllowedScopes,
            'audiences' => $client->AllowedAudiences,
            'ttl_seconds' => (int) $client->AccessTokenTtlSeconds,
            'active' => $client->IsActive,
        ];
    }

    private function revoke(string $client): void
    {
        IssuedToken::query()->where('TokenState', 'Active')
            ->where(fn ($query) => $query->where('IssuedToAuthenticatable', $client)
                ->orWhere('TokenPayload->client_id', $client))
            ->update(['TokenState' => 'Revoked']);
    }

    private function json(array $data, int $status = 200): JsonResponse
    {
        return response()->json($data, $status, ['Cache-Control' => 'no-store']);
    }
}
