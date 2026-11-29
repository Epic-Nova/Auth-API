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
use App\Services\EndpointDiscoveryCatalog;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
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
        if (NativeOperatorAccess::recognizes($caller)) {
            $contracts = EndpointSchemaManifest::contracts();
            $endpoints = array_values(array_filter(
                $endpoints,
                fn (array $endpoint): bool => ($contracts[$endpoint['operation']]['public'] ?? false)
                    || NativeOperatorAccess::allowsAuthOperation($endpoint['operation']),
            ));
        }
        $dashboard = null;
        if ($page === 1 && is_array($caller['Roles'] ?? null) && in_array('com.epicnova.roles.admin', $caller['Roles'], true)) {
            $canManageAttachments = app(AttachmentAccess::class)->canManage($caller);
            $visibleEndpoints = array_filter($endpoints, fn (array $endpoint): bool => $canManageAttachments
                || ! str_starts_with($endpoint['operation'], 'attachable-data.') || $endpoint['method'] === 'GET');
            $dashboard = DashboardSchemaPublication::project(
                $publication->publishedSchema()['dashboard'] ?? null,
                array_column($visibleEndpoints, 'operation'),
            );
        }

        return response()->json([
            'schema_version' => 1,
            'route_binding' => ConfirmPublishedAuthOperation::VERSION,
            'data' => array_slice($endpoints, ($page - 1) * $perPage, $perPage),
            'pagination' => ['page' => $page, 'per_page' => $perPage, 'total' => count($endpoints)],
        ] + ($dashboard === null ? [] : ['dashboard' => $dashboard]), 200, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
    }

    public function show(Request $request, string $operation, EndpointDiscoveryCatalog $catalog, BearerTokenService $tokens): JsonResponse
    {
        $caller = $this->caller($request, $tokens);
        $authenticated = $caller !== [] && (! NativeOperatorAccess::recognizes($caller) || NativeOperatorAccess::allowsAuthOperation($operation));
        $endpoint = $catalog->endpoints($operation, $authenticated)[0] ?? null;
        abort_if($endpoint === null, 404, 'Discovery operation not found.');

        return response()->json(['schema_version' => 1, 'data' => $endpoint], 200, ['Cache-Control' => 'no-store', 'Vary' => 'Authorization']);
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
