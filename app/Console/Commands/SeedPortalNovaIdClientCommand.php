<?php

namespace App\Console\Commands;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use RuntimeException;

class SeedPortalNovaIdClientCommand extends Command
{
    private const string NAME = 'Epic Nova Network Portal';

    private const array SCOPES = ['portal.network.read'];

    private const array AUDIENCES = ['com.epicnova.portal'];

    private const int TTL = 300;

    protected $signature = 'infra:seed-portal-nova-id-client';

    protected $description = 'Provision the local confidential Portal Nova ID client from mounted credentials';

    public function handle(): int
    {
        $id = $this->credential('INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE');
        $secret = $this->credential('INFRA_PORTAL_NOVA_ID_CLIENT_SECRET_FILE');
        if (! Str::isUuid($id) || ! preg_match('/^[A-Za-z0-9_-]{43}$/D', $secret)) {
            $this->error('The mounted Portal Nova ID credentials are unavailable or invalid.');

            return self::FAILURE;
        }

        try {
            DB::connection('AuthConnection')->transaction(function () use ($id, $secret): void {
                $identity = Authenticatable::query()->whereKey($id)->lockForUpdate()->first();
                $client = OAuthClient::query()->whereKey($id)->lockForUpdate()->first();
                if ($client !== null) {
                    if ($identity?->AuthenticatableType !== 'Application' || $identity->DeletedAt !== null
                        || $client->ClientName !== self::NAME || ! $client->IsActive
                        || $client->AllowedScopes !== self::SCOPES || $client->AllowedAudiences !== self::AUDIENCES
                        || (int) $client->AccessTokenTtlSeconds !== self::TTL
                        || ! Hash::check($secret, $client->ClientSecretHash)) {
                        throw new RuntimeException('Portal client already exists with different credentials or policy.');
                    }

                    return;
                }

                if ($identity !== null || OAuthClient::query()->where('ClientName', self::NAME)->exists()) {
                    throw new RuntimeException('Portal client identity conflicts with a pre-existing registration.');
                }

                Authenticatable::query()->create([
                    'AuthenticatableIdentifier' => $id,
                    'AuthenticatableType' => 'Application',
                ]);

                OAuthClient::query()->create([
                    'OAuthClientIdentifier' => $id,
                    'ApplicationIdentity' => null,
                    'ClientName' => self::NAME,
                    'ClientSecretHash' => Hash::make($secret),
                    'AllowedScopes' => self::SCOPES,
                    'AllowedAudiences' => self::AUDIENCES,
                    'AccessTokenTtlSeconds' => self::TTL,
                    'IsActive' => true,
                ]);
            });
            AuthenticationProvider::query()->firstOrCreate([
                'ProviderFriendlyIdentifier' => ProviderVerificationClient::PASSWORD,
            ], [
                'AuthenticationProviderIdentifier' => (string) Str::ulid(),
                'ProviderDescription' => 'Nova ID password provider',
                'ProviderLocation' => 'CDN',
                'ProviderState' => 'PublicAvailable',
                'bCanUserLoginWithProvider' => true,
                ...LoginFactorPolicy::defaultAttributes(ProviderVerificationClient::PASSWORD),
            ]);
        } catch (RuntimeException) {
            $this->error('The Portal Nova ID client could not be provisioned.');

            return self::FAILURE;
        }

        $this->info('The Portal Nova ID client is ready.');

        return self::SUCCESS;
    }

    private function credential(string $environment): string
    {
        $path = getenv($environment);
        if (! is_string($path) || $path === '' || ! is_file($path) || ! is_readable($path)) {
            return '';
        }

        return trim((string) file_get_contents($path, length: 128));
    }
}
