<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;

class AuthenticationBootstrapController extends Controller
{
    public function show(Request $request): JsonResponse
    {
        $tenant = $request->query('tenant');
        $tenantConfiguration = is_string($tenant)
            ? config('authentication-providers.tenants.'.$tenant, [])
            : [];
        $experience = array_replace_recursive(
            (array) config('authentication-providers.experience'),
            is_array($tenantConfiguration) ? $tenantConfiguration : [],
        );

        return response()->json([
            'contract_version' => config('authentication-providers.contract_version'),
            'tenant' => is_string($tenant) && $tenant !== '' ? $tenant : null,
            'sign_in' => Arr::only($experience['sign_in'], [
                'enabled', 'accepted_identifiers', 'start_path', 'generic_provider_options',
            ]),
            'registration' => Arr::only($experience['registration'], [
                'enabled', 'submit_path', 'fields', 'consents',
            ]),
            'rendering' => [
                'allowed_field_types' => config('authentication-providers.schema.allowed_field_types'),
                'allowed_step_types' => config('authentication-providers.schema.allowed_step_types'),
                'allows_executable_content' => false,
                'allows_remote_components' => false,
            ],
        ], 200, [
            'Cache-Control' => 'public, max-age=60',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
