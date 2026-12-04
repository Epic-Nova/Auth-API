<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Resources\v1\WorkloadProfileResource;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Shard;
use App\Models\Authorisation\ShardVpnAccess;
use App\Services\AttachmentAccess;
use App\Services\NetworkApplicationOwnership;
use App\Services\ServerLoginService;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Ramsey\Uuid\Uuid;

final class NetworkServerProfileController extends Controller
{
    private const array EDITABLE = [
        'description' => 'ShardDescription',
        'public_key' => 'ShardPublicKey',
        'active' => 'bIsActive',
        'api' => 'bApplicationProgrammingInterface',
        'inherit_parent' => 'bEnableParentShardInheritance',
        'vpn_access' => 'InfrastructureVpnAccess',
        'vpn_memberships' => 'InfrastructureVpnMemberships',
        'rabbit_public_inbox' => 'bInfrastructureRabbitPublicInbox',
        'rabbit_private_queue' => 'bInfrastructureRabbitPrivateQueue',
    ];

    public function index(Request $request, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $input = $request->validate([
            'page' => ['sometimes', 'integer', 'min:1', 'max:1000'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:50'],
            'search' => ['sometimes', 'string', 'max:255'],
        ]);
        $profiles = $this->accessibleApplications($request, $ownership);
        $oauthClients = OAuthClient::query()->pluck('OAuthClientIdentifier');
        $boundClients = Server::query()->whereKey($oauthClients->all())->pluck('ServerAuthenticatableIdentifier');
        $profiles->whereKeyNot($oauthClients->diff($boundClients)->all());
        if (isset($input['search'])) {
            $search = $input['search'];
            $matches = Server::query()->where(fn (Builder $query) => $query
                ->where('ShardIdentifier', $search)->orWhere('InfrastructureBootstrap->service', $search))
                ->pluck('ServerAuthenticatableIdentifier');
            $profiles->where(fn (Builder $query) => $query->whereKey($search)
                ->orWhereIn('AuthenticatableIdentifier', $matches));
        }
        $page = $profiles->orderBy('AuthenticatableIdentifier')
            ->paginate((int) ($input['per_page'] ?? 20), ['AuthenticatableIdentifier'], 'page', (int) ($input['page'] ?? 1));
        $ids = $page->getCollection()->modelKeys();
        $servers = Server::query()->whereKey($ids)->get()->keyBy('ServerAuthenticatableIdentifier');

        return $this->json([
            'manage_hosted' => $ownership->verifiedPlatformAdmin($request->attributes->get('bearer_payload')) !== null,
            'data' => array_map(fn (string $id): array => $this->summary($id, $servers->get($id)), $ids),
            'pagination' => ['page' => $page->currentPage(), 'per_page' => $page->perPage(), 'total' => $page->total()],
        ]);
    }

    public function show(Request $request, string $application, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $this->accessibleApplications($request, $ownership)->findOrFail($application);
        $server = Server::query()->findOrFail($application);

        return $this->json(['profile' => $this->profile($request, $server)]);
    }

    public function store(Request $request, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $owned = $this->accessibleApplications($request, $ownership);
        $input = $request->validate([
            'application_id' => ['required', 'uuid'],
            'shard_id' => ['required', 'string', 'max:255', 'regex:/\A[a-z0-9][a-z0-9._:-]*\z/'],
        ] + $this->rules(creating: true));
        $id = $owned->findOrFail($input['application_id'])->getKey();

        try {
            $server = DB::connection('RestrictionsConnection')->transaction(function () use ($owned, $id, $input, $request, $ownership): Server {
                return DB::connection('AuthConnection')->transaction(function () use ($owned, $id, $input, $request, $ownership): Server {
                    $owned->lockForUpdate()->findOrFail($id);
                    abort_if(Server::query()->whereKey($id)->exists(), 409, 'This Application already has a server profile.');
                    $server = new Server;
                    $server->forceFill([
                        'ShardIdentifier' => $input['shard_id'],
                        'ServerAuthenticatableIdentifier' => $id,
                        'InfrastructureVpnAccess' => ShardVpnAccess::PrivateNetwork,
                        'bEnableParentShardInheritance' => false,
                        'bApplicationProgrammingInterface' => false,
                    ]);
                    $this->save($request, $ownership, $server, $input);

                    return $server->refresh();
                });
            });
        } catch (UniqueConstraintViolationException) {
            abort(409, 'This Shard identifier or Application binding already exists.');
        }

        return $this->json(['profile' => $this->profile($request, $server)], 201);
    }

    public function createHosted(Request $request, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $payload = $request->attributes->get('bearer_payload');
        $admin = is_array($payload) ? $ownership->verifiedPlatformAdmin($payload) : null;
        abort_if($admin === null, 403);
        $input = $request->validate([
            'service' => ['required', 'string', 'max:128', 'regex:/\A[a-z0-9][a-z0-9._-]*\z/'],
            'shard_id' => ['required', 'string', 'max:255', 'regex:/\A[a-z0-9][a-z0-9._:-]*\z/'],
        ] + $this->rules(creating: true));

        $service = $input['service'];
        $id = Uuid::uuid5(Uuid::NAMESPACE_URL, 'https://api.epicnova.net/hosted-services/'.$service)->toString();
        try {
            $server = DB::connection('RestrictionsConnection')->transaction(function () use ($id, $service, $input, $request, $ownership): Server {
                return DB::connection('AuthConnection')->transaction(function () use ($id, $service, $input, $request, $ownership): Server {
                    abort_if(Server::query()->where('InfrastructureBootstrap->service', $service)->exists(), 409, 'The service already has a server profile.');
                    $identity = Authenticatable::query()->firstOrCreate(
                        ['AuthenticatableIdentifier' => $id],
                        ['AuthenticatableType' => 'Application'],
                    );
                    abort_unless($identity->AuthenticatableType === 'Application'
                        && $identity->ApplicationOwnerAccountIdentifier === null
                        && ! Server::query()->whereKey($id)->exists(), 409, 'The service identity is already in use.');
                    $server = new Server;
                    $server->forceFill([
                        'ShardIdentifier' => $input['shard_id'],
                        'ServerAuthenticatableIdentifier' => $id,
                        'InfrastructureVpnAccess' => ShardVpnAccess::PrivateNetwork,
                        'InfrastructureBootstrap' => ['service' => $service],
                        'bEnableParentShardInheritance' => false,
                        'bApplicationProgrammingInterface' => false,
                    ]);
                    $this->save($request, $ownership, $server, $input);

                    return $server->refresh();
                });
            });
        } catch (UniqueConstraintViolationException) {
            abort(409, 'The service or Shard identifier already has a profile.');
        }

        return $this->json(['profile' => $this->profile($request, $server)], 201);
    }

    public function update(Request $request, string $application, NetworkApplicationOwnership $ownership): JsonResponse
    {
        $owned = $this->accessibleApplications($request, $ownership);
        $owned->findOrFail($application);
        $input = $request->validate($this->rules());

        $server = DB::connection('RestrictionsConnection')->transaction(function () use ($application, $owned, $request, $ownership, $input): Server {
            $server = Server::query()->lockForUpdate()->findOrFail($application);
            $owned->findOrFail($application);
            $this->save($request, $ownership, $server, $input);

            return $server->refresh();
        });

        return $this->json(['profile' => $this->profile($request, $server)]);
    }

    public function attachments(Request $request, string $application, NetworkApplicationOwnership $ownership, AttachmentAccess $access): JsonResponse
    {
        $this->accessibleApplications($request, $ownership)->findOrFail($application);
        $server = Server::query()->findOrFail($application);
        $caller = $access->caller($request);
        $temporary = $request->routeIs('network-admin.server-profiles.temporary');
        $values = $temporary ? $server->temporarilyAttachedData() : $server->attachedData();
        if ($temporary) {
            $values->where(fn (Builder $query) => $query->whereNull('ExpiresAt')->orWhere('ExpiresAt', '>', now()));
        }
        $values->whereHas('attachableData', fn (Builder $query) => $access->allowExecute($access->restrictDefinitions($query, $caller)));
        $input = $request->validate(['page' => ['sometimes', 'integer', 'min:1', 'max:1000']]);
        $fields = ['AttachedOnIdentifier', 'AttachedOn', 'AttachedDataType'];
        $fields = $temporary
            ? [...$fields, 'TemporarilyAttachedDataIdentifier', 'TemporarilyAttachedData', 'ExpiresAt']
            : [...$fields, 'AttachedData', 'bIsPrimary'];
        $page = $values->orderBy($values->getModel()->getKeyName())->paginate(20, $fields, 'page', (int) ($input['page'] ?? 1));

        return $this->json(['data' => $page->items(), 'pagination' => [
            'page' => $page->currentPage(), 'per_page' => $page->perPage(), 'total' => $page->total(),
        ]]);
    }

    private function accessibleApplications(Request $request, NetworkApplicationOwnership $ownership): Builder
    {
        $payload = $request->attributes->get('bearer_payload');
        $admin = is_array($payload) ? $ownership->verifiedPlatformAdmin($payload) : null;
        $owner = $admin === null && is_array($payload) ? $ownership->verifiedOwner($payload) : null;
        abort_if($admin === null && $owner === null, 403, 'An active administrator Account session is required.');

        $applications = Authenticatable::query()->where('AuthenticatableType', 'Application');

        return $admin !== null ? $applications : $applications->where('ApplicationOwnerAccountIdentifier', $owner->getKey());
    }

    private function rules(bool $creating = false): array
    {
        return [
            'description' => ['sometimes', 'nullable', 'string', 'max:4096'],
            'public_key' => [$creating ? 'required' : 'sometimes', 'bail', 'required', 'string', 'max:16384',
                static function (string $attribute, string $key, Closure $fail): void {
                    if (! preg_match('/\A-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----\R[A-Za-z0-9+\/=\r\n]+-----END \1-----\z/', $key)
                        || openssl_pkey_get_public($key) === false) {
                        $fail('The :attribute must be a valid PEM public key.');
                    }
                }],
            'active' => [$creating ? 'required' : 'sometimes', 'boolean'],
            'api' => ['sometimes', 'boolean'],
            'inherit_parent' => ['sometimes', 'boolean'],
            'vpn_access' => ['sometimes', Rule::enum(ShardVpnAccess::class)],
            'vpn_memberships' => ['sometimes', 'array', 'list', 'max:32'],
            'vpn_memberships.*' => ['required', 'string', 'max:128', 'distinct', 'regex:'.ServerLoginService::SHARD_IDENTIFIER_PATTERN],
            'rabbit_public_inbox' => ['sometimes', 'boolean'],
            'rabbit_private_queue' => ['sometimes', 'boolean'],
        ];
    }

    private function save(Request $request, NetworkApplicationOwnership $ownership, Server $server, array $input): void
    {
        $profile = $this->profile($request, $server);
        if ((isset($input['vpn_access']) && $input['vpn_access'] !== $profile['vpn_access'])
            || (isset($input['vpn_memberships']) && $input['vpn_memberships'] !== $profile['vpn_memberships'])) {
            abort_if($ownership->verifiedAccountWithRole($request->attributes->get('bearer_payload'), 'com.epicnova.roles.admin') === null, 403,
                'Changing VPN network access requires a platform administrator.');
        }
        foreach (self::EDITABLE as $field => $column) {
            if (array_key_exists($field, $input)) {
                $server->forceFill([$column => $input[$field]]);
            }
        }
        if (($server->bInfrastructureRabbitPublicInbox || $server->bInfrastructureRabbitPrivateQueue)
            && ! Shard::supportsRabbitAddress($server->ShardIdentifier)) {
            throw ValidationException::withMessages(['rabbit_public_inbox' => 'This Shard identifier is incompatible with RabbitMQ delivery.']);
        }
        if ($server->publicRoutePrefix() !== null && (! $server->bIsActive || ! $server->bApplicationProgrammingInterface)) {
            throw ValidationException::withMessages(['active' => 'Remove the assigned public route before deactivating this API profile.']);
        }
        $server->saveOrFail();
    }

    private function summary(string $id, ?Server $server): array
    {
        return [
            'application_id' => $id,
            'shard_id' => $server?->ShardIdentifier,
            'label' => $server?->ShardIdentifier ?? 'Unbound Application',
            'service' => $server?->InfrastructureBootstrap['service'] ?? null,
            'active' => $server?->bIsActive,
        ];
    }

    private function profile(Request $request, Server $server): array
    {
        $profile = (new WorkloadProfileResource($server))->toArray($request);

        return $this->summary($server->getKey(), $server) + $profile + [
            'description' => $server->ShardDescription,
            'parent_shard' => $server->ParentShardIdentifier,
            'public_key' => $server->ShardPublicKey,
            'api' => $server->bApplicationProgrammingInterface,
            'inherit_parent' => $server->bEnableParentShardInheritance,
            'rabbit_public_inbox' => $server->bInfrastructureRabbitPublicInbox,
            'rabbit_private_queue' => $server->bInfrastructureRabbitPrivateQueue,
        ];
    }

    private function json(array $data, int $status = 200): JsonResponse
    {
        return response()->json($data, $status, ['Cache-Control' => 'no-store']);
    }
}
