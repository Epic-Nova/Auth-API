<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\AuthenticationProvider;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\BearerTokenService;
use App\Services\EndpointDiscoveryCatalog;
use App\Services\EndpointSchemaPublication;
use App\Services\Health\ServiceHealthProbes;
use App\Services\Health\SyntheticProbeClient;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class SyntheticProbeController extends Controller
{
    public const array CHECKS = ['runtime', 'profiles', 'discovery', 'auth-database', 'restrictions-database', 'application-database', 'redis', 'signing', 'password-provider'];

    private const array HEADERS = ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'];

    public function token(Request $request, SyntheticProbeClient $client): Response
    {
        $grant = $request->isJson() ? $request->json()->all() : $request->request->all();
        if ($request->query->count() || count($grant) !== 3 || ($grant['grant_type'] ?? null) !== 'client_credentials'
            || ($grant['scope'] ?? null) !== SyntheticProbeClient::SCOPE || ($grant['audience'] ?? null) !== SyntheticProbeClient::AUDIENCE) {
            return response()->json(['error' => 'invalid_request'], 400, self::HEADERS);
        }
        try {
            $token = $client->issue((string) $request->getUser(), (string) $request->getPassword());
        } catch (Throwable) {
            return response()->json(['error' => 'temporarily_unavailable'], 503, self::HEADERS);
        }
        if ($token === null) {
            return response()->json(['error' => 'invalid_client'], 401, self::HEADERS + ['WWW-Authenticate' => 'Basic realm="probes"']);
        }

        return response()->json(['access_token' => $token, 'token_type' => 'Bearer', 'expires_in' => SyntheticProbeClient::TTL,
            'scope' => SyntheticProbeClient::SCOPE], 200, self::HEADERS);
    }

    public function check(Request $request, string $check, SyntheticProbeClient $client): Response
    {
        if ($request->getRealMethod() !== 'GET' || $request->query->count() || $request->getContent() !== '') {
            return response('', 400, self::HEADERS);
        }
        try {
            $headers = $request->headers->all('Authorization');
            if (count($headers) !== 1 || ! preg_match('/\ABearer ([a-zA-Z0-9_-]{43})\z/', $headers[0], $match) || ! $client->accepts($match[1])) {
                return response('', 401, self::HEADERS + ['WWW-Authenticate' => 'Bearer realm="probes"']);
            }
            $healthy = $this->read($check);
        } catch (Throwable) {
            $healthy = false;
        }

        return response('', $healthy ? 204 : 503, self::HEADERS);
    }

    /** Never forward caller headers or input to the reviewed read handlers. */
    private function read(string $check): bool
    {
        return match ($check) {
            'runtime' => app(AuthenticationBootstrapController::class)->show(Request::create('/api/v1/authentication/bootstrap'))->isOk(),
            'profiles' => $this->profile(),
            'discovery' => app(EndpointDiscoveryController::class)->show(Request::create('/api/v1/discovery/endpoints/authentication.bootstrap'),
                'authentication.bootstrap', app(EndpointDiscoveryCatalog::class), app(BearerTokenService::class))->isOk(),
            'password-provider' => $this->provider(),
            'auth-database', 'restrictions-database', 'application-database', 'redis', 'signing' => app(ServiceHealthProbes::class)->probe(str_replace('-', '_', $check), 1500)['status'] === 'healthy',
            default => false,
        };
    }

    private function profile(): bool
    {
        $server = app(EndpointSchemaPublication::class)->configuredServer();

        return $server?->publicRoutePrefix() === 'auth' && ($server->InfrastructureBootstrap['service'] ?? null) === 'auth-api'
            && $server->authenticatable()->exists() && app(ShardController::class)->show($server->ShardIdentifier)->isOk();
    }

    private function provider(): bool
    {
        $password = ProviderVerificationClient::PASSWORD;
        $request = Request::create('/api/v1/authentication-providers/contracts', 'GET', ['provider' => $password]);

        return app(AuthenticationProviderContractController::class)->index($request)->isOk()
            && AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $password)->where('bCanUserLoginWithProvider', true)->exists();
    }
}
