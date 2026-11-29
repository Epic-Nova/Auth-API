<?php

namespace App\Http\Controllers;

use Illuminate\Http\JsonResponse;

class APIVersionController extends Controller
{
    public function index(string $version): JsonResponse
    {
        return response()->json([
            'api_version' => $version,
            'engine' => 'Celestia Nova Discovery Link',
            'features' => array_keys(CapabilityDiscoveryController::getFeaturesMapForVersion($version)),
        ]);
    }
}
