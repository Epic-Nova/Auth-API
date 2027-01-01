<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Middleware\ConfirmPublishedAuthOperation;
use App\Services\AttachmentAccess;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\BearerTokenService;
use App\Services\CdnContentAccess;
use App\Services\DashboardSchemaPublication;
use App\Services\DeveloperAccess;
use App\Services\EndpointDiscoveryCatalog;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use RuntimeException;

final class EndpointDiscoveryController extends Controller
{
    public function index(Request $request, EndpointDiscoveryCatalog $catalog, BearerTokenService $tokens, EndpointSchemaPublication $publication): JsonResponse
    {
        $validated = Validator::make($request->query(), [
            'page' => ['sometimes', 'integer', 'min:1', 'max:1000'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:50'],
            'dashboard' => ['sometimes', Rule::in(['cdn', 'storage'])],
        ])->validate();
        $page = (int) ($validated['page'] ?? 1);
        $perPage = (int) ($validated['per_page'] ?? 20);
        $caller = $this->caller($request, $tokens);
        if (($validated['dashboard'] ?? null) === 'storage') {
            abort_if($caller === [], 401, 'Sign in to view the Storage dashboard.');
            abort_unless(($caller['token_use'] ?? null) === PortalAccountAccess::USE, 403);
            $document = $publication->storageDashboard();
            abort_if($document === null, 404, 'The Storage dashboard is unavailable.');

            return response()->json(['data' => $document['dashboard'], 'operations' => $document['operations']], 200,
                ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
        }
        if (($validated['dashboard'] ?? null) === 'cdn') {
            $document = $publication->cdnDashboard();
            abort_if($document === null, 404, 'The CDN dashboard is unavailable.');
            $canManagePolicies = (($caller['token_use'] ?? null) === PortalAccountAccess::USE || NativeOperatorAccess::recognizes($caller))
                && is_array($caller['Permissions'] ?? null) && in_array(CdnContentAccess::PORTAL_MANAGE_POLICY, $caller['Permissions'], true);
            $operations = array_values(array_filter($document['operations'], fn (array $operation): bool => $canManagePolicies || ! str_starts_with($operation['operation'], 'cdn.policies.')));
            $dashboard = DashboardSchemaPublication::project($document['dashboard'], array_column($operations, 'operation'));
            abort_if($dashboard === null, 404, 'The CDN dashboard is unavailable.');

            return response()->json(['data' => $dashboard, 'operations' => $operations], 200,
                ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
        }
        $endpoints = $catalog->endpoints(authenticated: $caller !== []);
        $native = NativeOperatorAccess::recognizes($caller);
        if ($native) {
            $contracts = EndpointSchemaManifest::contracts();
            $endpoints = array_values(array_filter(
                $endpoints,
                fn (array $endpoint): bool => ($contracts[$endpoint['operation']]['public'] ?? false)
                    || NativeOperatorAccess::allowsAuthOperation($endpoint['operation']),
            ));
        }
        $isAdmin = is_array($caller['Roles'] ?? null) && in_array('com.epicnova.roles.admin', $caller['Roles'], true);
        $ownership = app(NetworkApplicationOwnership::class);
        $platformAdmin = $ownership->verifiedPlatformAdmin($caller) !== null;
        $developer = DeveloperAccess::resolve($caller);
        $canOAuth = $developer !== null;
        $canSessions = in_array('Auth.Session.Manage', (array) ($caller['Permissions'] ?? []), true);
        $networkOwner = $ownership->verifiedOwner($caller) !== null;
        $canManageProfiles = $platformAdmin || $networkOwner;
        $endpoints = array_values(array_filter($endpoints, fn (array $endpoint): bool => (! str_starts_with($endpoint['operation'], 'accounts.invitations.') || $platformAdmin)
            && (! str_starts_with($endpoint['operation'], 'oauth.grants.') || $this->canDiscoverConsent($caller))
            && (! str_starts_with($endpoint['operation'], 'oauth-management.') || $developer?->canDiscover($endpoint['operation']))
            && (! str_starts_with($endpoint['operation'], 'network-admin.server-profiles.')
                || ($canManageProfiles && ($platformAdmin || $endpoint['operation'] !== 'network-admin.server-profiles.create-hosted')))));
        $dashboard = null;
        if ($page === 1 && ($isAdmin || $canManageProfiles || $canOAuth || $canSessions)) {
            $canManageAttachments = app(AttachmentAccess::class)->canManage($caller);
            $document = $publication->publishedSchema()['dashboard'] ?? null;
            if (! $isAdmin && is_array($document['sections'] ?? null)) {
                $sections = array_column($document['sections'], null, 'id');
                $visible = array_filter(['oauth-management' => $canOAuth, 'sessions' => $canSessions, 'access-sessions' => $canSessions]);
                for ($id = $canManageProfiles ? 'server-profiles' : ''; isset($sections[$id]) && ! isset($visible[$id]); $id = $sections[$id]['parent'] ?? '') {
                    $visible[$id] = true;
                }
                $readable = array_fill_keys(array_column(array_filter($endpoints, fn (array $endpoint): bool => $endpoint['method'] === 'GET' && $endpoint['authentication'] === 'none'), 'operation'), true);
                $document['sections'] = array_values(array_map(static function (array $section) use ($readable): array {
                    if (! in_array($section['id'], ['server-profiles', 'oauth-management', 'sessions', 'access-sessions'], true)) {
                        $section['operations'] = array_values(array_filter($section['operations'], fn (array $action): bool => isset($readable[$action['operation']])));
                    }

                    return $section;
                }, array_intersect_key($sections, $visible)));
            }
            $visibleEndpoints = array_filter($endpoints, static function (array $endpoint) use ($canSessions, $canManageAttachments, $networkOwner, $native): bool {
                $operation = $endpoint['operation'];

                return match (true) {
                    $operation === 'network-admin.applications.list' => $networkOwner,
                    $operation === 'network-admin.mesh.snapshot' => $native && $networkOwner,
                    str_starts_with($operation, 'authentication.tokens.'), str_starts_with($operation, 'authentication.audit.') => $canSessions,
                    str_starts_with($operation, 'attachable-data.temporary.') => $canManageAttachments,
                    str_starts_with($operation, 'attachable-data.') => $canManageAttachments || $endpoint['method'] === 'GET',
                    default => true,
                };
            });
            $dashboard = DashboardSchemaPublication::project($document, array_column($visibleEndpoints, 'operation'));
        }

        return response()->json([
            'schema_version' => 1,
            'route_binding' => ConfirmPublishedAuthOperation::VERSION,
            'data' => array_slice($endpoints, ($page - 1) * $perPage, $perPage),
            'pagination' => ['page' => $page, 'per_page' => $perPage, 'total' => count($endpoints)],
        ] + ($page === 1 && $caller !== [] ? ['dashboard_access' => $platformAdmin ? 'platform-admin' : ($canManageProfiles ? 'network-admin' : 'member')] : [])
            + ($dashboard === null ? [] : ['dashboard' => $dashboard]), 200, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }

    public function resolve(Request $request, Router $router, EndpointDiscoveryCatalog $catalog, BearerTokenService $tokens): JsonResponse
    {
        $input = $request->validate([
            'method' => ['required', Rule::in(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])],
            'path' => ['required', 'string', 'max:2048', 'regex:#\A/api/v1/[A-Za-z0-9._~:/-]+\z#'],
        ]);
        abort_if(preg_match('#(?:^|/)\.{1,2}(?:/|$)#', $input['path']) || str_contains($input['path'], '//'), 404);
        $target = Request::create($input['path'], $input['method']);
        $route = $router->getRoutes()->match($target);
        $entry = $catalog->routeContract($input['method'], '/'.$route->uri());
        abort_if($entry === null, 404);

        $operation = $entry['operation'];
        $contract = $entry['contract'];
        $forwardBearer = $contract['authentication'] === 'required' || ! $contract['public'];
        if ($forwardBearer) {
            abort_unless($request->bearerToken() !== null, 401);
            $caller = $this->caller($request, $tokens);
            abort_if(NativeOperatorAccess::recognizes($caller) && ! NativeOperatorAccess::allowsAuthOperation($operation), 404);
            abort_if(str_starts_with($operation, 'oauth.grants.') && ! $this->canDiscoverConsent($caller), 404);
            if (str_starts_with($operation, 'oauth-management.')) {
                abort_unless(DeveloperAccess::resolve($caller)?->canDiscover($operation), 404);
            }
            if (str_starts_with($operation, 'network-admin.server-profiles.')) {
                abort_unless($this->canDiscoverServerProfileOperation($caller, $operation), 404);
            }
        }

        return response()->json([
            'route_binding' => ConfirmPublishedAuthOperation::VERSION,
            'forward_bearer' => $forwardBearer,
            'data' => $catalog->externalContract($operation, $contract),
        ], 200, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }

    public function show(Request $request, string $operation, EndpointDiscoveryCatalog $catalog, BearerTokenService $tokens): JsonResponse
    {
        $caller = $this->caller($request, $tokens);
        abort_if(str_starts_with($operation, 'oauth.grants.') && ! $this->canDiscoverConsent($caller), 404);
        if (str_starts_with($operation, 'oauth-management.')) {
            abort_unless(DeveloperAccess::resolve($caller)?->canDiscover($operation), 404);
        }
        if (str_starts_with($operation, 'network-admin.server-profiles.')) {
            abort_unless($this->canDiscoverServerProfileOperation($caller, $operation), 404);
        }
        $authenticated = $caller !== [] && (! NativeOperatorAccess::recognizes($caller) || NativeOperatorAccess::allowsAuthOperation($operation));
        $endpoint = $catalog->endpoints($operation, $authenticated)[0] ?? null;
        abort_if($endpoint === null, 404, 'Discovery operation not found.');

        return response()->json(['schema_version' => 1, 'data' => $endpoint], 200, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }

    private function canDiscoverConsent(array $caller): bool
    {
        return ($caller['token_use'] ?? null) === PortalAccountAccess::USE && ! isset($caller['parent_jti']);
    }

    private function canDiscoverServerProfileOperation(array $caller, string $operation): bool
    {
        $ownership = app(NetworkApplicationOwnership::class);

        return $operation === 'network-admin.server-profiles.create-hosted'
            ? $ownership->verifiedPlatformAdmin($caller) !== null
            : $ownership->canManageServerProfiles($caller);
    }

    private function caller(Request $request, BearerTokenService $tokens): array
    {
        if (! $request->headers->has('Authorization')) {
            return [];
        }

        try {
            return $tokens->resolvePayloadFromBearer($request->bearerToken());
        } catch (RuntimeException) {
            abort(401, 'A valid Auth API bearer is required for authenticated discovery.');
        }

    }
}
