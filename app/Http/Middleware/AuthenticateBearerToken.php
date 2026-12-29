<?php

namespace App\Http\Middleware;

use App\Services\Authentication\RequestBearer;
use App\Services\BearerTokenService;
use Closure;
use Illuminate\Http\Request;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateBearerToken
{
    public function __construct(private BearerTokenService $bearerTokenService) {}

    public function handle(Request $request, Closure $next): Response
    {
        try {
            $payload = RequestBearer::resolve($request, $this->bearerTokenService);
        } catch (RuntimeException $exception) {
            return response()->json([
                'error' => $exception->getMessage(),
            ], 401);
        }

        $request->attributes->set('bearer_payload', $payload);

        return $next($request);
    }
}
