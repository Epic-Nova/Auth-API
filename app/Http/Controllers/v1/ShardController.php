<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authorisation\Shard;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;

class ShardController extends Controller
{
    public const string ADMIN_ROLE = 'com.epicnova.roles.admin';

    public function index(): JsonResponse
    {
        return response()->json([
            'feature' => 'shards',
            'version' => 'v1',
            'capabilities' => CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'shards'),
            'shards' => Shard::query()->orderBy('ShardIdentifier')->get(),
        ]);
    }

    public function lookup(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'shard_identifier' => ['required', 'string', 'max:255'],
        ]);

        $shard = Shard::query()->find($validated['shard_identifier']);
        abort_if($shard === null, 404, 'Shard not found');

        return response()->json([
            'status' => 'success',
            'shard' => [
                'identifier' => $shard->ShardIdentifier,
                'name' => $shard->ShardIdentifier,
            ],
        ]);
    }

    public function list(): JsonResponse
    {
        return response()->json([
            'status' => 'success',
            'shards' => Shard::query()->orderBy('ShardIdentifier')->get(),
        ]);
    }

    public function show(string $id): JsonResponse
    {
        $shard = Shard::query()->find($id);
        abort_if($shard === null, 404, 'Shard not found');

        return response()->json([
            'status' => 'success',
            'shard' => $shard,
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $this->authorizeMutation($request, ['POST']);
        $request->mergeIfMissing(['shard_identifier' => $request->input('shard_name')]);

        $validated = $request->validate([
            'shard_identifier' => [
                'required', 'string', 'max:255', 'regex:/\A[a-z0-9][a-z0-9._:-]*\z/',
                Rule::unique(Shard::class, 'ShardIdentifier'),
            ],
            'shard_description' => ['nullable', 'string'],
            'shard_public_key' => ['bail', 'required', 'string', 'max:16384', $this->validatePublicKey()],
            'enable_parent_shard_inheritance' => ['nullable', 'boolean'],
            'is_application_programming_interface' => ['nullable', 'boolean'],
            'is_active' => ['required', 'boolean'],
            'server_authenticatable_identifier' => ['prohibited'],
            'ServerAuthenticatableIdentifier' => ['prohibited'],
        ]);

        $shard = Shard::query()->create([
            'ShardIdentifier' => $validated['shard_identifier'],
            'ShardDescription' => $validated['shard_description'] ?? null,
            'ShardPublicKey' => $validated['shard_public_key'],
            'bEnableParentShardInheritance' => $validated['enable_parent_shard_inheritance'] ?? false,
            'bApplicationProgrammingInterface' => $validated['is_application_programming_interface'] ?? false,
            'bIsActive' => $validated['is_active'],
        ]);

        return response()->json([
            'status' => 'created',
            'shard' => $shard,
        ], 201);
    }

    public function update(Request $request, string $id): JsonResponse
    {
        $this->authorizeMutation($request, ['PUT', 'PATCH']);

        $shard = Shard::query()->find($id);
        abort_if($shard === null, 404, 'Shard not found');

        $validated = $request->validate([
            'shard_identifier' => ['prohibited'],
            'shard_description' => ['nullable', 'string'],
            'shard_public_key' => ['bail', 'sometimes', 'required', 'string', 'max:16384', $this->validatePublicKey()],
            'enable_parent_shard_inheritance' => ['sometimes', 'boolean'],
            'is_application_programming_interface' => ['sometimes', 'boolean'],
            'is_active' => ['sometimes', 'boolean'],
            'server_authenticatable_identifier' => ['prohibited'],
            'ServerAuthenticatableIdentifier' => ['prohibited'],
        ]);

        $columns = [
            'shard_description' => 'ShardDescription',
            'shard_public_key' => 'ShardPublicKey',
            'enable_parent_shard_inheritance' => 'bEnableParentShardInheritance',
            'is_application_programming_interface' => 'bApplicationProgrammingInterface',
            'is_active' => 'bIsActive',
        ];

        foreach ($columns as $field => $column) {
            if (array_key_exists($field, $validated)) {
                $shard->{$column} = $validated[$field];
            }
        }

        $shard->save();

        return response()->json([
            'status' => 'updated',
            'shard' => $shard,
        ]);
    }

    public function destroy(Request $request, string $id): JsonResponse
    {
        $this->authorizeMutation($request, ['DELETE']);

        DB::connection('RestrictionsConnection')->transaction(function () use ($id): void {
            $shard = Shard::query()->lockForUpdate()->find($id);
            abort_if($shard === null, 404, 'Shard not found');
            abort_if($shard->ServerAuthenticatableIdentifier !== null, 409, 'A bound workload profile cannot be deleted.');

            $shard->delete();
        });

        return response()->json(['status' => 'deleted']);
    }

    /** @param list<string> $methods */
    private function authorizeMutation(Request $request, array $methods): void
    {
        abort_unless(in_array($request->method(), $methods, true), 405);

        $payload = $request->attributes->get('bearer_payload');
        abort_unless(is_array($payload), 401);
        abort_unless(in_array(self::ADMIN_ROLE, $payload['Roles'] ?? [], true), 403);
    }

    private function validatePublicKey(): Closure
    {
        return static function (string $attribute, string $key, Closure $fail): void {
            if (! preg_match('/\A-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----\R[A-Za-z0-9+\/=\r\n]+-----END \1-----\z/', $key)
                || openssl_pkey_get_public($key) === false) {
                $fail('The :attribute must be a valid PEM public key.');
            }
        };
    }
}
