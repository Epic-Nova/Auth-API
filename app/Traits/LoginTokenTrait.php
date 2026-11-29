<?php

namespace App\Traits;

use App\Services\Authentication\RefreshSession;
use Exception;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Jose\Component\Checker;
use Jose\Component\Checker\AlgorithmChecker;
use Jose\Component\Checker\ClaimCheckerManager;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSLoader;
use Jose\Component\Signature\JWSTokenSupport;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use Symfony\Component\Clock\NativeClock;

trait LoginTokenTrait
{
    /**
     * Build an Access Token (JWS) and a matching Refresh Token.
     */
    public function generateTokenPair(
        array $audiences,
        array $scopes,
        array $permissions,
        array $roles,
        array $subjects,
        int $lifetime,
        int $nbfOffset = 0,
        ?string $currentProfileId = null,
        ?string $oauthClientId = null,
        ?string $grantType = null,
        bool $requireRegistry = false,
    ): array {
        $jti = uniqid('jti_', true);
        $issuer = config('auth.jwt.issuer', 'auth.epicnova.net');
        $kid = config('auth.jwk.kid');

        Log::debug("Generating JWT pair. JTI: {$jti} for Issuer: {$issuer}");

        // Build Payload
        $payload = json_encode(array_filter([
            'iat' => time(),
            'nbf' => time() + $nbfOffset,
            'exp' => time() + $lifetime,
            'iss' => $issuer,
            'sub' => $subjects,
            'aud' => $audiences,
            'Scopes' => $scopes,
            'Permissions' => $permissions,
            'Roles' => $roles,
            'CurrentProfile' => $currentProfileId ?? Auth::user()?->current_profile_id ?? 'guest',
            'jti' => $jti,
            'client_id' => $oauthClientId,
            'scope' => implode(' ', $scopes),
            'grant_type' => $grantType,
        ], static fn (mixed $value): bool => $value !== null));

        $accessToken = $this->signJwt($payload, $kid);

        // Build & Sign Refresh Token
        $refreshTokenData = $this->generateRefreshJwt($jti, $issuer, $kid);

        // Fire database storage hook (Handles your IssuedTokenTrait)
        if (method_exists($this, 'ConstructIssuedToken')) {
            try {
                $this->ConstructIssuedToken($jti, $refreshTokenData['jti'], $payload);
            } catch (\Throwable $exception) {
                // The isolated local-bypass profile is allowed to validate the
                // signer before optional token-registry persistence is ready.
                // Every shared/production profile remains fail-closed.
                if ($requireRegistry || ! config('keyforge.local_login_bypass')) {
                    throw $exception;
                }
                Log::warning('Local bypass token registry persistence failed.', [
                    'exception' => get_class($exception),
                ]);
            }
        }

        return [
            'access_token' => $accessToken,
            'access_token_jti' => $jti,
            'refresh_token' => $refreshTokenData['token'],
            'refresh_token_jti' => $refreshTokenData['jti'],
        ];
    }

    /**
     * Create a signed back-reference Refresh Token
     */
    private function generateRefreshJwt(string $parentJti, string $issuer, string $kid): array
    {
        $refreshJti = 'rt_'.bin2hex(random_bytes(24));
        $now = time();
        $lifetime = max(1, min(2592000, (int) config('auth.jwt.refresh_ttl', 86400)));

        $payload = json_encode([
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $lifetime,
            'iss' => $issuer,
            'aud' => [RefreshSession::AUDIENCE],
            'jti' => $refreshJti,
            'token_use' => 'refresh',
            'OriginalTokenJTI' => $parentJti,
        ], JSON_THROW_ON_ERROR);

        return [
            'token' => $this->signJwt($payload, $kid, RefreshSession::TYPE),
            'jti' => $refreshJti,
        ];
    }

    private function signJwt(string $payload, string $kid, ?string $type = null): string
    {
        $headers = ['alg' => 'PS512', 'kid' => $kid];
        if ($type !== null) {
            $headers['typ'] = $type;
        }

        $jws = (new JWSBuilder(new AlgorithmManager([new PS512])))->create()
            ->withPayload($payload)
            ->addSignature($this->getJwkFromConfig(), $headers)
            ->build();

        return (new CompactSerializer)->serialize($jws);
    }

    /**
     * Universal parser & validator for tokens using web-token framework managers
     *
     * @throws Exception
     */
    public function verifyAndDecodeToken(string $token, array $requiredClaims = [], ?string $expectedType = null): array
    {
        $algorithmManager = new AlgorithmManager([new PS512]);
        $jwsVerifier = new JWSVerifier($algorithmManager);
        $serializerManager = new JWSSerializerManager([new CompactSerializer]);
        $headerChecker = new HeaderCheckerManager([new AlgorithmChecker(['PS512'])], [new JWSTokenSupport]);

        try {
            $jws = (new JWSLoader($serializerManager, $jwsVerifier, $headerChecker))
                ->loadAndVerifyWithKey($token, $this->getJwkFromConfig(), $signatureIndex);
            if ($expectedType !== null && ($jws->getSignature($signatureIndex)->getProtectedHeader()['typ'] ?? null) !== $expectedType) {
                throw new Exception('Invalid token type.');
            }

            $payload = json_decode($jws->getPayload(), true, flags: JSON_THROW_ON_ERROR);
            if (! is_array($payload)) {
                throw new Exception('Invalid token claims.');
            }

            // Execute fundamental security checks
            $clock = new NativeClock('UTC');
            $leeway = (int) config('auth.jwt.leeway', 0);
            $claimChecker = new ClaimCheckerManager([
                new Checker\ExpirationTimeChecker($clock, $leeway),
                new Checker\IssuedAtChecker($clock, $leeway),
                new Checker\NotBeforeChecker($clock, $leeway),
                new Checker\IssuerChecker([config('auth.jwt.issuer', 'auth.epicnova.net')]),
            ]);

            $claimChecker->check($payload, $requiredClaims);

            return $payload;

        } catch (Exception $e) {
            Log::debug('Token verification failed.', ['exception' => $e::class]);
            if (method_exists($this, 'HandleError')) {
                $this->HandleError('errors.com.epicnova.token.invalid', [], ['msg' => $e->getMessage()]);
            }
            throw $e;
        }
    }

    /**
     * Resolve JWK object dynamically from application runtime config
     */
    public function getJwkFromConfig(): JWK
    {
        return new JWK(config('auth.jwk'));
    }
}
