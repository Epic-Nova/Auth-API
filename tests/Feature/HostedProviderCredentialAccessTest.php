<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\Role;
use App\Models\Authorisation\Scope;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\HostedProviderCredentialAccess;
use App\Services\Authentication\HostedProviderWorkloadAccess;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\BearerTokenService;
use App\Services\ServerInstanceAuthority;
use App\Services\ServerInstanceKey;
use App\Services\ServerLoginService;
use Database\Seeders\AuthenticationProviderSeeder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use Jose\Component\KeyManagement\JWKFactory;
use Symfony\Component\HttpKernel\Exception\HttpException;

const HOSTED_CREDENTIALS_URL = '/api/v1/internal/authentication-providers/credentials';
const HOSTED_CREDENTIALS_AUDIENCE = 'com.epicnova.auth.provider-credentials';
const HOSTED_CREDENTIALS_READ = 'credential.read-status';
const HOSTED_CREDENTIALS_APPLY = 'credential.apply-replacement';

beforeEach(function (): void {
    $connection = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    $packages = [];
    foreach ([ProviderVerificationClient::PASSWORD, ProviderVerificationClient::TOTP] as $provider) {
        $packages[$provider] = ['version' => '1.3.0', 'sha256' => hash('sha256', $provider), 'contract' => ['id' => $provider]];
    }
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'test-signer'])->all(),
        'auth.jwt.workload_ttl' => 3600,
        'authentication-providers.hosted_packages' => $packages,
        'cache.default' => 'array',
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $connection,
        'database.connections.RestrictionsConnection' => $connection,
    ]);

    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_2306[45]*_table.php')) as $migration) {
            (require $migration)->up();
        }
        (require database_path('migrations/RestrictionsConnection/2026_11_02_184815_add_public_route_prefix_to_shards.php'))->up();
        (require database_path('migrations/RestrictionsConnection/2026_11_29_000003_add_network_delivery_to_shards.php'))->up();
    });
    DB::usingConnection('AuthConnection', function (): void {
        Schema::create('AttachableData', function (Blueprint $table): void {
            $table->string('AttachableDataName')->primary();
            $table->string('AttachableDataCategory')->nullable();
            $table->string('AttachableDataDescription')->nullable();
            $table->string('AttachableForType');
            $table->string('AccessType');
            $table->boolean('bCanHaveMultiple');
            $table->integer('MaxAllowedCharacters');
        });

        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230610_create_authentication_providers_table.php',
            '2026_05_18_230611_create_attached_authentication_providers_table.php',
            '2026_05_18_230616_create_attached_data_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
            '2026_11_29_030000_move_provider_credentials_to_attached_data.php',
            '2026_11_29_040000_create_hosted_provider_workload_grants.php',
            '2026_11_29_040100_create_hosted_provider_credential_invocations.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });

    $this->seed(AuthenticationProviderSeeder::class);
    $this->authority = new HostedProviderTestAuthority;
    $this->app->instance(ServerInstanceAuthority::class, $this->authority);
    $this->workloads = app(HostedProviderWorkloadAccess::class);
    $this->access = app(HostedProviderCredentialAccess::class);
    $this->credentials = app(ProviderCredentialAttachments::class);
});

test('a leased provider can read its exact credential status and apply an Auth-approved replacement', function (): void {
    $provider = ProviderVerificationClient::TOTP;
    $account = hostedProviderTestAccount();
    $enrollment = hostedProviderTestEnrollment($provider, $account);
    $otherEnrollment = hostedProviderTestEnrollment(ProviderVerificationClient::PASSWORD, $account);
    $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    $totp = fn (int $step): string => json_encode([
        'version' => 1,
        'secret' => $secret,
        'last_accepted_timestep' => $step,
    ], JSON_THROW_ON_ERROR);
    $password = json_encode(['version' => 1, 'password_hash' => password_hash('test-only password', PASSWORD_BCRYPT)], JSON_THROW_ON_ERROR);
    expect($this->credentials->replace($enrollment, null, $totp(100)))->toBeTrue()
        ->and($this->credentials->replace($otherEnrollment, null, $password))->toBeTrue();

    [, $jwt, $token] = hostedProviderTestWorkload($provider);
    $claims = app(BearerTokenService::class)->resolvePayloadFromBearer($jwt, HOSTED_CREDENTIALS_AUDIENCE);
    expect($claims['aud'])->toBe([HOSTED_CREDENTIALS_AUDIENCE])
        ->and($claims['Scopes'])->toBe(['auth.provider.credentials.totp'])
        ->and($claims['Permissions'])->toBe(['auth.provider.credentials.totp.invoke'])
        ->and($claims['Roles'])->toBe([]);

    $revision = $this->credentials->read($enrollment)['revision'];
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $account->getKey(), $enrollment->getKey());
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, hostedProviderTestPayload($provider, $enrollment, $invocation))
        ->assertOk()->assertExactJson(['present' => true, 'revision' => $revision]);

    $replacement = $totp(101);
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_APPLY, $account->getKey(), $enrollment->getKey(), $revision, $replacement);
    $payload = hostedProviderTestPayload($provider, $enrollment, $invocation, HOSTED_CREDENTIALS_APPLY);
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload + ['replacement_document' => $totp(102)])->assertUnprocessable();
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertOk()->assertExactJson(['applied' => true]);
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertForbidden();

    $current = $this->credentials->read($enrollment);
    expect($current['document'])->toBe($replacement)
        ->and($current['revision'])->not->toBe($revision)
        ->and($this->credentials->read($otherEnrollment)['document'])->toBe($password);
});

test('valid provider JWTs require exact account, enrollment, provider, purpose and token consent', function (): void {
    $provider = ProviderVerificationClient::PASSWORD;
    $account = hostedProviderTestAccount();
    $enrollment = hostedProviderTestEnrollment($provider, $account);
    $otherProvider = ProviderVerificationClient::TOTP;
    $otherEnrollment = hostedProviderTestEnrollment($otherProvider, $account);
    $otherAccount = hostedProviderTestAccount();
    $foreignEnrollment = hostedProviderTestEnrollment($provider, $otherAccount);

    [$server, $jwt, $token] = hostedProviderTestWorkload($provider);
    [, $otherJwt] = hostedProviderTestWorkload($otherProvider);
    [$sameProviderJwt] = hostedProviderTestIssue($server, $this->authority);
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $account->getKey(), $enrollment->getKey());
    $payload = hostedProviderTestPayload($provider, $enrollment, $invocation);

    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, $payload + ['attached_data_type' => 'other-attachment'])->assertUnprocessable();
    foreach ([
        ['provider_id' => $otherProvider],
        ['purpose' => HOSTED_CREDENTIALS_APPLY],
        ['account_id' => $otherAccount->getKey()],
        ['enrollment_id' => $otherEnrollment->getKey()],
        ['account_id' => $otherAccount->getKey(), 'enrollment_id' => $foreignEnrollment->getKey()],
    ] as $changes) {
        $this->postJson(HOSTED_CREDENTIALS_URL, array_replace($payload, $changes))->assertForbidden();
    }
    $this->withToken($otherJwt)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertForbidden();
    $this->withToken($sameProviderJwt)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertForbidden();
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, $payload)
        ->assertOk()->assertExactJson(['present' => false, 'revision' => null]);
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertForbidden();
});

test('a consent cannot be issued for a different provider enrollment or used after the enrollment is disabled', function (): void {
    $provider = ProviderVerificationClient::PASSWORD;
    $account = hostedProviderTestAccount();
    $enrollment = hostedProviderTestEnrollment($provider, $account);
    $otherEnrollment = hostedProviderTestEnrollment(ProviderVerificationClient::TOTP, $account);
    [, $jwt, $token] = hostedProviderTestWorkload($provider);
    $grant = fn (AttachedAuthenticationProvider $target): string => $this->access->grant(
        $provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $account->getKey(), $target->getKey(),
    );

    expect(fn () => $grant($otherEnrollment))->toThrow(HttpException::class);
    $invocation = $grant($enrollment);
    $enrollment->update(['ProviderState' => 'Disabled']);
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, hostedProviderTestPayload($provider, $enrollment, $invocation))->assertForbidden();
});

test('credential requests reject missing, altered, wrong-audience and inactive signed workload tokens', function (): void {
    $provider = ProviderVerificationClient::PASSWORD;
    $enrollment = hostedProviderTestEnrollment($provider, hostedProviderTestAccount());
    [$server, $jwt, $token, $instanceKey] = hostedProviderTestWorkload($provider);
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $enrollment->AuthenticatableIdentifier, $enrollment->getKey());
    $payload = hostedProviderTestPayload($provider, $enrollment, $invocation);

    $unrelated = Server::factory()->create(['ShardPublicKey' => 'fixture profile key']);
    $audience = Shard::query()->create(['ShardIdentifier' => 'unrelated.fixture-audience', 'ShardPublicKey' => 'fixture audience key']);
    $scope = Scope::query()->create(['ScopeIdentifier' => 'unrelated.fixture-scope', 'ScopeShard' => $audience->getKey()]);
    $role = Role::query()->create(['RoleIdentifier' => 'unrelated.fixture-role']);
    $role->scopes()->attach($scope->getKey(), ['RoleScopeReferenceIdentifier' => (string) Str::ulid()]);
    $unrelated->authenticatable->roles()->attach($role->getKey(), ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()]);
    [$wrongAudience] = hostedProviderTestIssue($unrelated, $this->authority);
    expect(app(BearerTokenService::class)->resolvePayloadFromBearer($wrongAudience, $audience->getKey())['aud'])->toBe([$audience->getKey()]);

    [$header, $claims, $signature] = explode('.', $jwt);
    $tampered = $header.'.'.$claims.'.'.($signature[0] === 'a' ? 'b' : 'a').substr($signature, 1);
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertUnauthorized();
    $this->withToken($tampered)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertUnauthorized();
    $this->withToken($wrongAudience)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertUnauthorized();
    $this->authority->retire($server, $token->WorkloadInstanceIdentifier, $instanceKey);
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertUnauthorized();
});

test('provider approval and the current Application grant must still match the workload token', function (): void {
    $provider = ProviderVerificationClient::PASSWORD;
    $enrollment = hostedProviderTestEnrollment($provider, hostedProviderTestAccount());
    [$server, $jwt, $token, $instanceKey] = hostedProviderTestWorkload($provider, lease: false);
    $package = config('authentication-providers.hosted_packages')[$provider];
    $lease = fn (string $version, string $digest, string $key): mixed => $this->workloads->lease(
        $provider, $token->getKey(), $token->WorkloadInstanceIdentifier, $key, $version, $digest,
    );
    expect(fn () => $lease($package['version'], str_repeat('f', 64), $instanceKey))->toThrow(DomainException::class)
        ->and(fn () => $lease('9.9.9', $package['sha256'], $instanceKey))->toThrow(DomainException::class)
        ->and(fn () => $lease($package['version'], $package['sha256'], 'unrelated-recipient-key'))->toThrow(DomainException::class);
    $lease($package['version'], $package['sha256'], $instanceKey);
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $enrollment->AuthenticatableIdentifier, $enrollment->getKey());
    $payload = hostedProviderTestPayload($provider, $enrollment, $invocation);

    $packages = config('authentication-providers.hosted_packages');
    config(['authentication-providers.hosted_packages' => array_replace($packages, [$provider => array_replace($package, ['sha256' => str_repeat('f', 64)])])]);
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertForbidden();
    config(['authentication-providers.hosted_packages' => $packages]);

    $server->authenticatable->roles()->detach();
    $server->authenticatable->permissions()->detach();
    $this->postJson(HOSTED_CREDENTIALS_URL, $payload)->assertUnauthorized();
});

test('the operator command provisions a dedicated API Shard and requires exact live lease evidence', function (): void {
    $command = 'nova:hosted-provider-workload';
    $provider = ProviderVerificationClient::PASSWORD;
    $server = Server::factory()->create(['ShardPublicKey' => 'fixture profile key', 'bApplicationProgrammingInterface' => false]);
    $register = ['action' => 'register', 'provider' => $provider];
    $binding = ['--shard' => $server->ShardIdentifier, '--application' => $server->getKey()];
    $this->artisan($command, $register)->assertExitCode(2);
    $this->artisan($command, $register + $binding)->assertFailed();

    $server->forceFill(['bApplicationProgrammingInterface' => true])->save();
    $this->artisan($command, $register + $binding + ['--jti' => str_repeat('a', 64)])->assertExitCode(2);
    $this->artisan($command, $register + $binding)->assertSuccessful();
    $this->artisan($command, array_replace($register + $binding, ['provider' => ProviderVerificationClient::TOTP]))->assertFailed();

    [$jwt, $token, $instanceKey] = hostedProviderTestIssue($server, $this->authority);
    $package = config('authentication-providers.hosted_packages')[$provider];
    $lease = [
        'action' => 'lease', 'provider' => $provider,
        '--jti' => $token->getKey(), '--instance' => $token->WorkloadInstanceIdentifier,
        '--package-version' => $package['version'], '--package-sha256' => $package['sha256'],
    ];
    $this->artisan($command, $lease)->assertExitCode(2);
    $this->artisan($command, $lease + ['--key-id' => 'different-recipient-key'])->assertFailed();
    $this->artisan($command, $lease + ['--key-id' => $instanceKey])->assertSuccessful();

    $enrollment = hostedProviderTestEnrollment($provider, hostedProviderTestAccount());
    $invocation = $this->access->grant($provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $enrollment->AuthenticatableIdentifier, $enrollment->getKey());
    $server->forceFill(['bApplicationProgrammingInterface' => false])->save();
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, hostedProviderTestPayload($provider, $enrollment, $invocation))->assertForbidden();
});

test('expired consents and revoked provider leases deny access even while the JWT is signed and unexpired', function (): void {
    $provider = ProviderVerificationClient::PASSWORD;
    $enrollment = hostedProviderTestEnrollment($provider, hostedProviderTestAccount());
    [, $jwt, $token] = hostedProviderTestWorkload($provider);
    $grant = fn (): string => $this->access->grant(
        $provider, $token->getKey(), HOSTED_CREDENTIALS_READ, $enrollment->AuthenticatableIdentifier, $enrollment->getKey(),
    );
    $expired = $grant();
    $this->travel(10)->minutes();
    expect(app(BearerTokenService::class)->resolvePayloadFromBearer($jwt, HOSTED_CREDENTIALS_AUDIENCE)['jti'])->toBe($token->getKey());
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, hostedProviderTestPayload($provider, $enrollment, $expired))->assertForbidden();

    $pending = $grant();
    $this->workloads->revokeLease($provider, $token->getKey());
    $this->postJson(HOSTED_CREDENTIALS_URL, hostedProviderTestPayload($provider, $enrollment, $pending))->assertForbidden();
});

test('competing Auth-approved replacements on the same revision allow only the first commit', function (): void {
    $provider = ProviderVerificationClient::TOTP;
    $enrollment = hostedProviderTestEnrollment($provider, hostedProviderTestAccount());
    $totp = fn (int $step): string => json_encode([
        'version' => 1,
        'secret' => 'JBSWY3DPEHPK3PXP',
        'last_accepted_timestep' => $step,
    ], JSON_THROW_ON_ERROR);
    expect($this->credentials->replace($enrollment, null, $totp(100)))->toBeTrue();
    $revision = $this->credentials->read($enrollment)['revision'];
    [, $jwt, $token] = hostedProviderTestWorkload($provider);

    $grant = fn (int $step): string => $this->access->grant(
        $provider, $token->getKey(), HOSTED_CREDENTIALS_APPLY, $enrollment->AuthenticatableIdentifier,
        $enrollment->getKey(), $revision, $totp($step),
    );
    $approved = hostedProviderTestPayload($provider, $enrollment, $grant(101), HOSTED_CREDENTIALS_APPLY);
    $stale = hostedProviderTestPayload($provider, $enrollment, $grant(102), HOSTED_CREDENTIALS_APPLY);
    $this->withToken($jwt)->postJson(HOSTED_CREDENTIALS_URL, $approved)->assertOk();
    $this->postJson(HOSTED_CREDENTIALS_URL, $stale)->assertConflict();
    $this->postJson(HOSTED_CREDENTIALS_URL, $stale)->assertForbidden();
    expect($this->credentials->read($enrollment)['document'])->toBe($totp(101));
});

function hostedProviderTestAccount(): Account
{
    $identity = Authenticatable::query()->create([
        'AuthenticatableIdentifier' => (string) Str::uuid(),
        'AuthenticatableType' => 'Account',
    ]);

    return Account::query()->create(['AccountIdentifier' => $identity->getKey(), 'Region' => 'Europe']);
}

function hostedProviderTestEnrollment(string $provider, Account $account): AttachedAuthenticationProvider
{
    $definition = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $provider)->sole();

    return AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account->getKey(),
        'AuthenticationProviderIdentifier' => $definition->getKey(),
        'ProviderState' => 'Verified',
    ]);
}

/** @return array{provider_id: string, purpose: string, account_id: string, enrollment_id: string, invocation: string} */
function hostedProviderTestPayload(string $provider, AttachedAuthenticationProvider $enrollment, string $invocation, string $purpose = HOSTED_CREDENTIALS_READ): array
{
    return [
        'provider_id' => $provider,
        'purpose' => $purpose,
        'account_id' => $enrollment->AuthenticatableIdentifier,
        'enrollment_id' => $enrollment->getKey(),
        'invocation' => $invocation,
    ];
}

/** @return array{Server, string, IssuedToken, string} */
function hostedProviderTestWorkload(string $provider, bool $lease = true): array
{
    $server = Server::factory()->create(['ShardPublicKey' => 'fixture profile key']);
    $workloads = app(HostedProviderWorkloadAccess::class);
    $workloads->register($provider, $server->ShardIdentifier, $server->getKey());
    [$jwt, $token, $instanceKey] = hostedProviderTestIssue($server, app(ServerInstanceAuthority::class));
    if ($lease) {
        $package = config('authentication-providers.hosted_packages')[$provider];
        $workloads->lease($provider, $token->getKey(), $token->WorkloadInstanceIdentifier, $instanceKey, $package['version'], $package['sha256']);
    }

    return [$server, $jwt, $token, $instanceKey];
}

/** @return array{string, IssuedToken, string} */
function hostedProviderTestIssue(Server $server, HostedProviderTestAuthority $authority): array
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_export($key, $privateKey);
    $instance = 'test-'.strtolower((string) Str::ulid());
    $instanceKey = new ServerInstanceKey('kid-'.$instance, openssl_pkey_get_details($key)['key']);
    $authority->attest($server, $instance, $instanceKey);

    $encryptedToken = app(ServerLoginService::class)->issue($server->ShardIdentifier, $instance, HostedProviderTestAuthority::PEER);
    $jwe = (new CompactSerializer)->unserialize($encryptedToken);
    $decrypter = new JWEDecrypter(new AlgorithmManager([new RSAOAEP256, new A256GCM]));
    expect($decrypter->decryptUsingKey($jwe, JWKFactory::createFromKey($privateKey), 0))->toBeTrue();

    $token = IssuedToken::query()->where('WorkloadInstanceIdentifier', $instance)->sole();

    return [$jwe->getPayload(), $token, $instanceKey->identifier];
}

final class HostedProviderTestAuthority implements ServerInstanceAuthority
{
    public const string PEER = '198.51.100.7';

    /** @var array<string, array<string, ServerInstanceKey>> */
    private array $keys = [];

    public function attest(Server $server, string $instance, ServerInstanceKey $key): void
    {
        $this->keys[$server->ShardIdentifier][$instance] = $key;
    }

    public function retire(Server $server, string $instance, string $key): void
    {
        if ($this->isActive($server->ShardIdentifier, $instance, $key)) {
            unset($this->keys[$server->ShardIdentifier][$instance]);
        }
    }

    public function authorizeLogin(string $shardIdentifier, string $instanceId, string $clientIp): ?ServerInstanceKey
    {
        return $clientIp === self::PEER ? ($this->keys[$shardIdentifier][$instanceId] ?? null) : null;
    }

    public function isActive(string $shardIdentifier, string $instanceId, string $keyIdentifier): bool
    {
        return ($this->keys[$shardIdentifier][$instanceId]->identifier ?? null) === $keyIdentifier;
    }
}
