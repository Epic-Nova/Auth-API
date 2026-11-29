<?php

namespace App\Http\Middleware;

use App\Services\Authentication\AccountSettingsAccess;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class AuthenticateAccountSettings
{
    public function __construct(private AccountSettingsAccess $access) {}

    public function handle(Request $request, Closure $next): Response
    {
        $request->attributes->set('account_settings_session', $this->access->resolve($request->bearerToken()));

        $response = $next($request);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
