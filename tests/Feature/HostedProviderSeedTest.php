<?php

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\AuthenticationProviderParameter;
use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\ProviderMeshPrincipal;
use App\Services\Authentication\ProviderVerificationClient;
use Database\Seeders\AuthenticationProviderParameterSeeder;
use Database\Seeders\AuthenticationProviderSeeder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230610_create_authentication_providers_table.php',
            '2026_07_23_000001_create_oauth_clients_table.php',
            '2026_07_23_000003_add_application_identity_to_oauth_clients_table.php',
            '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
        // SQLite stores the migration's SET declaration as text.
        Schema::create('AuthenticationProvidersParameters', function (Blueprint $table): void {
            $table->ulid('AuthenticationProviderParameterIdentifier')->primary();
            $table->foreignUlid('AuthenticationProviderIdentifier')->constrained('AuthenticationProviders', 'AuthenticationProviderIdentifier');
            $table->string('ParameterName');
            $table->string('AttachableDataName')->nullable();
            $table->boolean('bIsParameterRequired');
            $table->string('ParameterForType');
            $table->string('ParameterStoreIn');
            $table->timestamp('CreatedAt')->useCurrent();
        });
    });
});

test('the hosted manifest seeds only metadata and retains operator provider definitions on retry', function (): void {
    $seeders = [AuthenticationProviderSeeder::class, AuthenticationProviderParameterSeeder::class];
    $this->seed($seeders);
    expect(AuthenticationProvider::query()->count())->toBe(0);
    $password = ProviderVerificationClient::PASSWORD;
    $totp = ProviderVerificationClient::TOTP;
    $declaration = static fn (string $field): array => [
        'version' => '1.2.0', 'sha256' => str_repeat('c', 64),
        'contract' => ['steps' => [['fields' => [['id' => $field, 'required' => true]]]]],
    ];
    config(['authentication-providers.hosted_packages' => [
        $password => $declaration('password'), $totp => $declaration('code'), 'unapproved' => $declaration('unused'),
    ]]);
    $operatorProvider = AuthenticationProvider::query()->create([
        'AuthenticationProviderIdentifier' => (string) Str::ulid(), 'ProviderFriendlyIdentifier' => $password,
        'ProviderDescription' => 'Operator Password definition', 'ProviderLocation' => 'CDN',
    ]);

    $this->seed($seeders);
    $this->seed($seeders);
    $provider = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $totp)->firstOrFail();
    expect(AuthenticationProvider::query()->count())->toBe(2)
        ->and(AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $password)->value('ProviderDescription'))->toBe('Operator Password definition')
        ->and($operatorProvider->fresh()->LoginFactorStage)->toBe('Primary')
        ->and($operatorProvider->fresh()->LoginFactorChannel)->toBe('Password')
        ->and($operatorProvider->fresh()->bCanUserLoginWithProvider)->toBeFalse()
        ->and($provider->ProviderLocation)->toBe('Remote')
        ->and($provider->ProviderCreator)->toBeNull()
        ->and($provider->LoginFactorStage)->toBe('Secondary')
        ->and($provider->LoginFactorChannel)->toBe('Authenticator')
        ->and(AuthenticationProviderParameter::query()->orderBy('ParameterName')->pluck('ParameterName')->all())->toBe(['code', 'password'])
        ->and(AuthenticationProviderParameter::query()->whereNotNull('AttachableDataName')->count())->toBe(0)
        ->and(Authenticatable::query()->count())->toBe(0)
        ->and(OAuthClient::query()->count())->toBe(0);
});

test('the Provider Mesh identity is pinned and loses access when the registered client changes', function (): void {
    $identifier = (string) Str::uuid();
    $file = tempnam(sys_get_temp_dir(), 'provider-mesh-id');
    file_put_contents($file, $identifier);
    $setting = 'INFRA_PROVIDER_MESH_READER_ID_FILE';
    $old = getenv($setting);
    putenv($setting.'='.$file);
    try {
        $scope = 'mesh.registry.read';
        $claims = ['client_id' => $identifier, 'sub' => ['client_id:'.$identifier], 'grant_type' => 'client_credentials',
            'aud' => ['celestianova'], 'Scopes' => [$scope]];
        Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Application']);
        $client = OAuthClient::query()->create([
            'OAuthClientIdentifier' => $identifier, 'ClientName' => 'InfrastructureBoot Provider Mesh READER',
            'ClientSecretHash' => 'fixture', 'AllowedAudiences' => ['celestianova'], 'AllowedScopes' => [$scope],
            'IsActive' => true,
        ]);
        expect(ProviderMeshPrincipal::allows($claims, $scope))->toBeTrue()
            ->and(ProviderMeshPrincipal::allows($claims, 'mesh.registry.write'))->toBeFalse()
            ->and(ProviderMeshPrincipal::allows([...$claims, 'sub' => []], $scope))->toBeFalse()
            ->and(ProviderMeshPrincipal::allows([...$claims, 'Scopes' => [$scope, 'mesh.registry.write']], $scope))->toBeFalse();
        $client->forceFill(['AllowedScopes' => [$scope, 'mesh.registry.write']])->save();
        expect(ProviderMeshPrincipal::allows($claims, $scope))->toBeFalse();
    } finally {
        putenv($old === false ? $setting : $setting.'='.$old);
        unlink($file);
    }
});
