<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\BearerTokenService;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use RuntimeException;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;

class AuthorisationController extends Controller
{
    private const string ADMIN_ROLE = 'com.epicnova.roles.admin';

    private const string IDENTIFIER_RULE = 'regex:/\A[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\z/';

    private const array ROLE_RELATIONSHIPS = [
        'permission_identifiers' => ['permissions', 'RolePermissionReferenceIdentifier'],
        'scope_identifiers' => ['scopes', 'RoleScopeReferenceIdentifier'],
        'shard_identifiers' => ['shards', 'RoleShardReferenceIdentifier'],
        'permission_collection_identifiers' => ['permissionCollections', 'RolePermissionCollectionReferenceIdentifier'],
    ];

    public function __construct(private readonly BearerTokenService $bearerTokenService) {}

    /**
     * Matches: GET /api/v1/authorisation
     */
    public function index(): JsonResponse
    {
        $myCapabilities = CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'authorisation');

        $roles = Role::query()->with(['permissions', 'scopes'])->orderBy('RoleIdentifier')->get();

        return response()->json([
            'feature' => 'authorisation',
            'version' => 'v1',
            'capabilities' => $myCapabilities,
            'roles' => $roles,
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/lookup
     */
    public function lookup(Request $request): JsonResponse
    {
        $roleIdentifier = $request->query('role_identifier');

        if (! is_string($roleIdentifier) || $roleIdentifier === '') {
            return response()->json(['error' => 'role_identifier query parameter is required'], 422);
        }

        $role = Role::query()
            ->where('RoleIdentifier', $roleIdentifier)
            ->first();

        if (! $role) {
            return response()->json(['error' => 'Role not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'role' => [
                'identifier' => $role->RoleIdentifier,
                'name' => $role->RoleIdentifier,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/list
     */
    public function list(Request $request): JsonResponse
    {
        return $this->catalogue($request, new Role, 'roles');
    }

    /**
     * Matches: GET /api/v1/authorisation/{id}
     */
    public function show(string $id): JsonResponse
    {
        $role = Role::query()->find($id);

        if (! $role) {
            return response()->json(['error' => 'Role not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'role' => $this->roleDetails($role),
        ]);
    }

    /**
     * Matches: POST /api/v1/authorisation
     */
    public function store(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $request->validate([
            'role_identifier' => ['required', 'string', self::IDENTIFIER_RULE, Rule::unique(Role::class, 'RoleIdentifier')],
            'parent_role_identifier' => ['nullable', 'string', 'max:255', Rule::exists(Role::class, 'RoleIdentifier')],
        ]);

        $role = Role::query()->create([
            'RoleIdentifier' => $validated['role_identifier'],
            'ParentRoleIdentifier' => $validated['parent_role_identifier'] ?? null,
        ]);

        return response()->json([
            'status' => 'created',
            'role' => $role,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/authorisation/{id}
     */
    public function update(Request $request, ?string $id = null): JsonResponse
    {
        $this->authorizeWrite($request, 'PUT', 'PATCH');
        $id ??= $request->validate(['role_identifier' => ['required', 'string', 'max:255']])['role_identifier'];
        $rules = [
            'parent_role_identifier' => ['sometimes', 'nullable', 'string', 'max:255', Rule::exists(Role::class, 'RoleIdentifier')],
        ];
        foreach (self::ROLE_RELATIONSHIPS as $field => $relationship) {
            $rules[$field] = ['sometimes', 'array', 'list', 'max:500'];
            $rules[$field.'.*'] = ['required', 'string', self::IDENTIFIER_RULE, 'distinct:strict'];
        }
        $validated = $request->validate($rules);

        $role = Role::query()->find($id);

        if (! $role) {
            return response()->json(['error' => 'Role not found'], 404);
        }

        $details = $role->getConnection()->transaction(function () use ($role, $validated): array {
            $role = Role::query()->lockForUpdate()->findOrFail($role->getKey());
            if (array_key_exists('parent_role_identifier', $validated)) {
                $parent = $validated['parent_role_identifier'];
                $this->validateParentAssignment($role, 'ParentRoleIdentifier', 'parent_role_identifier', $parent);
                $role->update(['ParentRoleIdentifier' => $parent]);
            }

            foreach (self::ROLE_RELATIONSHIPS as $field => [$relationship, $reference]) {
                if (! array_key_exists($field, $validated)) {
                    continue;
                }
                $relation = $role->{$relationship}();
                $related = $relation->getRelated();
                $ids = $validated[$field];
                $canonical = $related->newQuery()->whereKey($ids)->pluck($related->getKeyName())->all();
                if (array_diff($ids, $canonical) !== []) {
                    throw ValidationException::withMessages([$field => 'Every identifier must match an existing record.']);
                }
                $current = array_fill_keys($relation->allRelatedIds()->all(), true);
                $links = [];
                foreach ($ids as $identifier) {
                    $links[$identifier] = isset($current[$identifier]) ? [] : [$reference => (string) Str::ulid()];
                }
                $relation->sync($links);
            }

            return $this->roleDetails($role);
        }, 3);

        return response()->json(['status' => 'updated', 'role' => $details]);
    }

    /**
     * Matches: DELETE /api/v1/authorisation/{id}
     */
    public function destroy(Request $request, ?string $id = null): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $id ??= $request->validate(['role_identifier' => ['required', 'string', 'max:255']])['role_identifier'];
        $role = Role::query()->find($id);

        if (! $role) {
            return response()->json(['error' => 'Role not found'], 404);
        }

        $role->delete();

        return response()->json(['status' => 'deleted']);
    }

    /**
     * Matches: GET /api/v1/authorisation/index-scope
     */
    public function indexScope(): JsonResponse
    {
        $scopes = Scope::query()->orderBy('ScopeIdentifier')->get();

        return response()->json([
            'status' => 'success',
            'scopes' => $scopes,
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/lookup-scope
     */
    public function lookupScope(Request $request): JsonResponse
    {
        $scopeIdentifier = $request->query('scope_identifier');

        if (! is_string($scopeIdentifier) || $scopeIdentifier === '') {
            return response()->json(['error' => 'scope_identifier query parameter is required'], 422);
        }

        $scope = Scope::query()
            ->where('ScopeIdentifier', $scopeIdentifier)
            ->first();

        if (! $scope) {
            return response()->json(['error' => 'Scope not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'scope' => [
                'identifier' => $scope->ScopeIdentifier,
                'name' => $scope->ScopeIdentifier,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/list-scope
     */
    public function listScope(Request $request): JsonResponse
    {
        return $this->catalogue($request, new Scope, 'scopes');
    }

    /**
     * Matches: POST /api/v1/authorisation/create-scope
     */
    public function createScope(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $request->validate([
            'scope_identifier' => ['required', 'string', self::IDENTIFIER_RULE, Rule::unique(Scope::class, 'ScopeIdentifier')],
            'scope_description' => ['nullable', 'string', 'max:255'],
            'scope_shard' => ['required', 'string', 'max:255', Rule::exists(Shard::class, 'ShardIdentifier')],
            'is_active' => ['required', 'boolean'],
        ]);

        $scope = Scope::query()->create([
            'ScopeIdentifier' => $validated['scope_identifier'],
            'ScopeDescription' => $validated['scope_description'] ?? null,
            'ScopeShard' => $validated['scope_shard'],
            'bIsActive' => $validated['is_active'],
        ]);

        return response()->json([
            'status' => 'created',
            'scope' => $scope,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/authorisation/update-scope
     */
    public function updateScope(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'PUT', 'PATCH');
        $validated = $request->validate([
            'scope_identifier' => ['required', 'string', 'max:255'],
            'scope_description' => ['sometimes', 'nullable', 'string', 'max:255'],
            'scope_shard' => ['sometimes', 'required', 'string', 'max:255', Rule::exists(Shard::class, 'ShardIdentifier')],
            'is_active' => ['sometimes', 'required', 'boolean'],
        ]);

        $scope = Scope::query()->find($validated['scope_identifier']);
        if (! $scope) {
            return response()->json(['error' => 'Scope not found'], 404);
        }

        if (array_key_exists('scope_description', $validated)) {
            $scope->ScopeDescription = $validated['scope_description'];
        }
        if (array_key_exists('scope_shard', $validated)) {
            $scope->ScopeShard = $validated['scope_shard'];
        }
        if (array_key_exists('is_active', $validated)) {
            $scope->bIsActive = $validated['is_active'];
        }

        $scope->save();

        return response()->json([
            'status' => 'updated',
            'scope' => $scope,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/authorisation/delete-scope
     */
    public function deleteScope(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $scopeIdentifier = $request->input('scope_identifier');

        if (! is_string($scopeIdentifier) || $scopeIdentifier === '') {
            return response()->json(['error' => 'scope_identifier is required'], 422);
        }

        $scope = Scope::query()->where('ScopeIdentifier', $scopeIdentifier)->first();

        if (! $scope) {
            return response()->json(['error' => 'Scope not found'], 404);
        }

        $scope->delete();

        return response()->json(['status' => 'deleted']);
    }

    /**
     * Matches: GET /api/v1/authorisation/index-permission
     */
    public function indexPermission(): JsonResponse
    {
        $permissions = Permission::query()->orderBy('PermissionIdentifier')->get();

        return response()->json([
            'status' => 'success',
            'permissions' => $permissions,
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/lookup-permission
     */
    public function lookupPermission(Request $request): JsonResponse
    {
        $permissionIdentifier = $request->query('permission_identifier');

        if (! is_string($permissionIdentifier) || $permissionIdentifier === '') {
            return response()->json(['error' => 'permission_identifier query parameter is required'], 422);
        }

        $permission = Permission::query()
            ->where('PermissionIdentifier', $permissionIdentifier)
            ->first();

        if (! $permission) {
            return response()->json(['error' => 'Permission not found'], 404);
        }

        return response()->json([
            'status' => 'success',
            'permission' => [
                'identifier' => $permission->PermissionIdentifier,
                'name' => $permission->PermissionIdentifier,
            ],
        ]);
    }

    /**
     * Matches: GET /api/v1/authorisation/list-permission
     */
    public function listPermission(Request $request): JsonResponse
    {
        return $this->catalogue($request, new Permission, 'permissions');
    }

    /**
     * Matches: POST /api/v1/authorisation/create-permission
     */
    public function createPermission(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'POST');
        $validated = $request->validate([
            'permission_identifier' => ['required', 'string', self::IDENTIFIER_RULE, Rule::unique(Permission::class, 'PermissionIdentifier')],
            'permission_description' => ['nullable', 'string', 'max:255'],
            'parent_permission' => ['nullable', 'string', 'max:255', Rule::exists(Permission::class, 'PermissionIdentifier')],
            'permission_scope' => ['nullable', 'string', 'max:255', Rule::exists(Scope::class, 'ScopeIdentifier')],
            'is_active' => ['required', 'boolean'],
        ]);

        $permission = Permission::query()->create([
            'PermissionIdentifier' => $validated['permission_identifier'],
            'PermissionDescription' => $validated['permission_description'] ?? null,
            'ParentPermission' => $validated['parent_permission'] ?? null,
            'PermissionScope' => $validated['permission_scope'] ?? null,
            'bIsActive' => $validated['is_active'],
        ]);

        return response()->json([
            'status' => 'created',
            'permission' => $permission,
        ], 201);
    }

    /**
     * Matches: PUT /api/v1/authorisation/update-permission
     */
    public function updatePermission(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'PUT', 'PATCH');
        $validated = $request->validate([
            'permission_identifier' => ['required', 'string', 'max:255'],
            'permission_description' => ['sometimes', 'nullable', 'string', 'max:255'],
            'parent_permission' => ['sometimes', 'nullable', 'string', 'max:255', Rule::exists(Permission::class, 'PermissionIdentifier')],
            'permission_scope' => ['sometimes', 'nullable', 'string', 'max:255', Rule::exists(Scope::class, 'ScopeIdentifier')],
            'is_active' => ['sometimes', 'required', 'boolean'],
        ]);

        $permission = Permission::query()->find($validated['permission_identifier']);
        if (! $permission) {
            return response()->json(['error' => 'Permission not found'], 404);
        }

        $permission = $permission->getConnection()->transaction(function () use ($permission, $validated): Permission {
            $permission = Permission::query()->lockForUpdate()->findOrFail($permission->getKey());

            if (array_key_exists('parent_permission', $validated)) {
                $parent = $validated['parent_permission'];
                $this->validateParentAssignment($permission, 'ParentPermission', 'parent_permission', $parent);
                $permission->ParentPermission = $parent;
            }
            if (array_key_exists('permission_description', $validated)) {
                $permission->PermissionDescription = $validated['permission_description'];
            }
            if (array_key_exists('permission_scope', $validated)) {
                $permission->PermissionScope = $validated['permission_scope'];
            }
            if (array_key_exists('is_active', $validated)) {
                $permission->bIsActive = $validated['is_active'];
            }

            $permission->save();

            return $permission;
        }, 3);

        return response()->json([
            'status' => 'updated',
            'permission' => $permission,
        ]);
    }

    /**
     * Matches: DELETE /api/v1/authorisation/delete-permission
     */
    public function deletePermission(Request $request): JsonResponse
    {
        $this->authorizeWrite($request, 'DELETE');
        $permissionIdentifier = $request->input('permission_identifier');

        if (! is_string($permissionIdentifier) || $permissionIdentifier === '') {
            return response()->json(['error' => 'permission_identifier is required'], 422);
        }

        $permission = Permission::query()->where('PermissionIdentifier', $permissionIdentifier)->first();

        if (! $permission) {
            return response()->json(['error' => 'Permission not found'], 404);
        }

        $permission->delete();

        return response()->json(['status' => 'deleted']);
    }

    /** The editor pages over identifiers. Keep the unpaged representation for existing API clients. */
    private function catalogue(Request $request, Model $model, string $collection): JsonResponse
    {
        $key = $model->getKeyName();
        $query = $model->newQuery()->orderBy($key);
        if (! $request->hasAny(['page', 'per_page', 'search'])) {
            if ($model instanceof Role) {
                $query->with(['permissions', 'scopes']);
            }

            return response()->json(['status' => 'success', $collection => $query->get()]);
        }
        $data = $request->validate([
            'page' => ['sometimes', 'integer', 'between:1,1000'],
            'per_page' => ['sometimes', 'integer', 'between:1,50'],
            'search' => ['sometimes', 'nullable', 'string', 'max:120'],
        ]);
        $search = trim($data['search'] ?? '');
        if ($search !== '') {
            // Search literally even for identifiers such as APP_KEY and PERMISSION_RW.
            $pattern = strtr(strtolower($search), ['!' => '!!', '%' => '!%', '_' => '!_']);
            $query->whereRaw("LOWER({$key}) LIKE ? ESCAPE '!'", ['%'.$pattern.'%']);
        }
        $size = (int) ($data['per_page'] ?? 20);
        $page = (int) ($data['page'] ?? 1);
        $total = (clone $query)->count();

        return response()->json(['status' => 'success', $collection => $query->forPage($page, $size)->get(),
            'pagination' => ['page' => $page, 'per_page' => $size, 'total' => $total]]);
    }

    private function roleDetails(Role $role): array
    {
        $role->load(array_column(self::ROLE_RELATIONSHIPS, 0));
        $details = $role->toArray() + ['parent_role_identifier' => $role->ParentRoleIdentifier];
        foreach (self::ROLE_RELATIONSHIPS as $field => [$relationship]) {
            $details[$field] = $role->{$relationship}->modelKeys();
        }

        return $details;
    }

    private function authorizeWrite(Request $request, string ...$methods): void
    {
        if (! in_array($request->method(), $methods, true)) {
            throw new MethodNotAllowedHttpException($methods);
        }

        try {
            $payload = $this->bearerTokenService->resolvePayloadFromBearer($request->bearerToken());
        } catch (RuntimeException) {
            abort(401);
        }

        $roles = $payload['Roles'] ?? null;
        abort_unless(is_array($roles) && in_array(self::ADMIN_ROLE, $roles, true), 403);
    }

    private function validateParentAssignment(Model $record, string $attribute, string $input, ?string $parent): void
    {
        $visited = [$record->getKey() => true];

        while ($parent !== null) {
            $ancestor = $record->newQuery()->lockForUpdate()->find($parent);
            if ($ancestor === null) {
                throw ValidationException::withMessages([$input => 'The selected parent does not exist.']);
            }

            $key = $ancestor->getKey();
            if (isset($visited[$key])) {
                throw ValidationException::withMessages([$input => 'The selected parent would create a cycle.']);
            }

            $visited[$key] = true;
            $parent = $ancestor->getAttribute($attribute);
        }
    }
}
