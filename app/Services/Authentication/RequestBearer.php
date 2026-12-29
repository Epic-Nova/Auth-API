<?php

namespace App\Services\Authentication;

use App\Http\Middleware\ConfirmPublishedAuthOperation;
use App\Services\BearerTokenService;
use Illuminate\Http\Request;
use WeakReference;

/** Share a successful verification only within this request's operation and authentication middleware. */
final readonly class RequestBearer
{
    private function __construct(private WeakReference $request, private string $digest, private array $claims) {}

    public static function resolve(Request $request, BearerTokenService $tokens): array
    {
        $digest = hash('sha256', serialize([
            $request->method(), $request->path(), $request->headers->all(ConfirmPublishedAuthOperation::HEADER),
            $request->headers->all('Authorization'),
        ]));
        $verified = $request->attributes->get(self::class);
        if ($verified instanceof self && $verified->request->get() === $request && hash_equals($verified->digest, $digest)) {
            return $verified->claims;
        }

        $claims = $tokens->resolvePayloadFromBearer($request->bearerToken());
        $request->attributes->set(self::class, new self(WeakReference::create($request), $digest, $claims));

        return $claims;
    }
}
