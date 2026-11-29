<?php

namespace App\Http\Controllers;

use App\Services\BearerTokenService;
use App\Services\EndpointDiscoveryCatalog;
use Illuminate\Routing\Router;
use Illuminate\Support\Str;
use RuntimeException;

class CapabilityDiscoveryController extends Controller
{
    /** @return array<string, class-string|null> */
    public static function getFeaturesMapForVersion(string $version): array
    {
        return array_map(static fn (array $feature): ?string => $feature['handler'], self::features($version));
    }

    public static function getCapabilitiesForFeature(string $version, string $featureKey): array
    {
        return self::features($version)[$featureKey]['functions'] ?? [];
    }

    private static function features(string $version): array
    {
        if ($version !== 'v1') {
            return [];
        }

        $catalog = app(EndpointDiscoveryCatalog::class)->endpoints(authenticated: self::authenticated(), allowCompatibility: false);
        if ($catalog === []) {
            return [];
        }

        $routes = [];
        foreach (app(Router::class)->getRoutes() as $route) {
            foreach ($route->methods() as $method) {
                $routes[$method.' '.$route->uri()] = $route;
            }
        }

        $features = [];
        foreach ($catalog as $endpoint) {
            if (preg_match('~\A/api/(?:[a-z][a-z0-9-]*/)?v1/([a-z][a-z0-9-]*)(/.*)?\z~', $endpoint['path'], $path) !== 1) {
                continue;
            }

            $feature = $path[1];
            $route = $routes[$endpoint['method'].' api/v1/'.$feature.($path[2] ?? '')] ?? null;
            if ($route === null) {
                continue;
            }

            $action = $route->getActionMethod();
            $name = match ($action) {
                '__invoke', 'Closure' => Str::afterLast($endpoint['operation'], '.'),
                'destroy' => 'delete',
                'store' => str_ends_with($endpoint['operation'], '.create') ? 'create' : 'store',
                default => Str::kebab($action),
            };
            $features[$feature]['handler'] ??= $route->getControllerClass();
            $features[$feature]['functions'][$name] = $endpoint;
        }

        ksort($features);

        return $features;
    }

    private static function authenticated(): bool
    {
        $request = request();
        if (is_array($request->attributes->get('bearer_payload'))) {
            return true;
        }
        if (! $request->headers->has('Authorization')) {
            return false;
        }

        try {
            app(BearerTokenService::class)->resolvePayloadFromBearer($request->bearerToken());
        } catch (RuntimeException) {
            return false;
        }

        return true;
    }
}
