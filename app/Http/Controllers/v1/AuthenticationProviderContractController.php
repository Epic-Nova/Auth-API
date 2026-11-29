<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AuthenticationProviderContractController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $providers = config('authentication-providers.providers', []);
        foreach ($providers as &$provider) {
            if (! config('authentication-providers.password_recovery.enabled')) {
                unset($provider['recovery']);
            }
        }
        unset($provider);

        $providerIdentifier = $request->query('provider');

        if (is_string($providerIdentifier) && $providerIdentifier !== '') {
            if (! array_key_exists($providerIdentifier, $providers)) {
                return response()->json([
                    'error' => [
                        'code' => 'auth.provider_not_found',
                        'message' => 'Authentication provider contract not found.',
                    ],
                ], 404);
            }

            $providers = [$providerIdentifier => $providers[$providerIdentifier]];
        }

        return response()->json([
            'contract_version' => config('authentication-providers.contract_version'),
            'schema' => config('authentication-providers.schema'),
            'security' => config('authentication-providers.security'),
            'error_codes' => config('authentication-providers.error_codes'),
            'providers' => array_values($providers),
        ], 200, [
            'Cache-Control' => 'public, max-age=300',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
