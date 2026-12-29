<?php

namespace App\Http\Middleware;

use App\Services\Authentication\RequestBearer;
use App\Services\BearerTokenService;
use App\Services\EndpointDiscoveryCatalog;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

final class ConfirmPublishedAuthOperation
{
    public const string HEADER = 'X-Epic-Nova-Auth-Operation';

    public const int VERSION = 1;

    public function __construct(private readonly EndpointDiscoveryCatalog $catalog, private readonly BearerTokenService $tokens) {}

    public function handle(Request $request, Closure $next): Response
    {
        $headers = $request->headers->all(self::HEADER);
        if ($headers === []) {
            return $next($request);
        }

        $operation = count($headers) === 1 ? $headers[0] : '';
        abort_unless(preg_match('/\A[a-z][a-z0-9-]{0,31}(?:\.[a-z][a-z0-9-]{0,31}){1,4}\z/', $operation) === 1, 404);
        $contract = $this->catalog->boundContract($operation);
        $route = $request->route();
        abort_unless($contract !== null && $route instanceof Route && $contract['method'] === $request->method()
            && $contract['path'] === '/'.$route->uri(), 404);

        if (! $contract['public']) {
            try {
                RequestBearer::resolve($request, $this->tokens);
            } catch (RuntimeException) {
                abort(401);
            }

            if ($contract['authentication'] !== 'required' && $request->method() !== 'GET') {
                abort(403);
            }
        }

        $response = $next($request);
        $response->headers->set(self::HEADER, $operation);

        return $response;
    }
}
