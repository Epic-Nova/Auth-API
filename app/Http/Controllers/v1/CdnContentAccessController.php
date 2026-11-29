<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\CdnAssetSelection;
use App\Services\CdnContentAccess;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use JsonException;

final class CdnContentAccessController extends Controller
{
    private const int MAX_BATCH_ASSETS = 32;

    private const int MAX_BATCH_BYTES = 32768;

    public function __invoke(Request $request, CdnContentAccess $access): JsonResponse
    {
        if (! $this->trustedAuthority($request)) {
            return $this->decision(false, false, 403);
        }

        $input = $this->input($request, 2048);
        $asset = null;
        if (is_array($input) && ($input['capability'] ?? null) === CdnContentAccess::CAPABILITY) {
            unset($input['capability']);
            $asset = CdnAssetSelection::from($input);
        }
        if ($asset === null) {
            return $this->decision(false, false, 422);
        }

        $actor = $access->actor($request->bearerToken());
        if ($actor === null) {
            return $this->decision(false, false, 401);
        }

        return $this->decision($actor['scoped'], $access->resourceAccess([$asset], $actor)[0]);
    }

    public function batch(Request $request, CdnContentAccess $access): JsonResponse
    {
        if (! $this->trustedAuthority($request)) {
            return $this->batchDecision([], 403);
        }

        $input = $this->input($request, self::MAX_BATCH_BYTES);
        if ($input === null || count($input) !== 2 || ($input['capability'] ?? null) !== CdnContentAccess::CAPABILITY
            || ! is_array($input['assets'] ?? null) || ! array_is_list($input['assets'])
            || $input['assets'] === [] || count($input['assets']) > self::MAX_BATCH_ASSETS) {
            return $this->batchDecision([], 422);
        }

        $assets = [];
        foreach ($input['assets'] as $candidate) {
            $asset = is_array($candidate) ? CdnAssetSelection::from($candidate) : null;
            if ($asset === null) {
                return $this->batchDecision([], 422);
            }
            $assets[] = $asset;
        }

        $actor = $access->actor($request->bearerToken());
        if ($actor === null) {
            return $this->batchDecision([], 401);
        }

        return $this->batchDecision($actor['scoped']
            ? $access->resourceAccess($assets, $actor)
            : array_fill(0, count($assets), false));
    }

    private function input(Request $request, int $maximum): ?array
    {
        $encoding = $request->headers->all('Content-Encoding');
        if (! $request->isJson() || $request->query() !== [] || ($encoding !== [] && $encoding !== ['identity'])
            || strlen($request->getContent()) > $maximum) {
            return null;
        }
        try {
            $input = json_decode($request->getContent(), true, 5, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        return is_array($input) && ! array_is_list($input) ? $input : null;
    }

    /** @param list<bool> $allowed */
    private function batchDecision(array $allowed, int $status = 200): JsonResponse
    {
        return response()->json(['allowed' => $allowed], $status, ['Cache-Control' => 'no-store']);
    }

    private function trustedAuthority(Request $request): bool
    {
        $file = config('infrastructure.cdn_verifier_token_file');
        $secret = is_string($file) && $file !== '' ? @file_get_contents($file, length: 46) : false;
        $credential = $request->headers->all('X-Infra-Authority');

        return is_string($secret) && preg_match('~\A([a-zA-Z0-9_-]{43})(?:\r?\n)?\z~', $secret, $match) === 1
            && count($credential) === 1 && hash_equals($match[1], $credential[0]);
    }

    private function decision(bool $tokenAllowed, bool $resourceAllowed, ?int $status = null): JsonResponse
    {
        $allowed = $tokenAllowed && $resourceAllowed;

        return response()->json([
            'allowed' => $allowed,
            'token_allowed' => $tokenAllowed,
            'resource_allowed' => $resourceAllowed,
        ], $status ?? ($allowed ? 200 : 403), ['Cache-Control' => 'no-store']);
    }
}
