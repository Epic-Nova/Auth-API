<?php

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Services\Authentication\PasswordResetService;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderContractRelease;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\Authentication\ProviderVerificationUnavailable;
use App\Services\Authentication\SendPasswordRecoveryEmail;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Mail\Transport\ArrayTransport;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function () {
    $this->gatewayToken = Str::random(43);
    $this->gatewayCredentialFile = tempnam(sys_get_temp_dir(), 'nova-auth-provider-fixture');
    $this->gatewayReplies = [];
    $this->totpFixture = null;
    file_put_contents($this->gatewayCredentialFile, $this->gatewayToken.PHP_EOL);

    $packages = ProviderContractRelease::read(base_path('tests/Fixtures/hosted-provider-contracts.json'));
    config([
        'authentication-providers.providers' => array_map(fn (array $package) => $package['contract'], $packages),
        'authentication-providers.experience.sign_in.generic_provider_options' => ['com.epicnova.authentication_provider.password'],
        'authentication-providers.gateway.origin' => 'https://gateway.fixture',
        'authentication-providers.gateway.token_file' => $this->gatewayCredentialFile,
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'cache.default' => 'array',
        'database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true],
    ]);
    config(['database.connections.RestrictionsConnection' => config('database.connections.AuthConnection')]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });
    Cache::flush();
    $schema = Schema::connection('AuthConnection');
    $schema->create('OAuthClients', function (Blueprint $table): void {
        $table->uuid('OAuthClientIdentifier')->primary();
        $table->string('ClientSecretHash');
        $table->boolean('IsActive');
    });
    $schema->create('Authenticatable', function (Blueprint $table): void {
        $table->uuid('AuthenticatableIdentifier')->primary();
        $table->string('AuthenticatableType');
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('Accounts', function (Blueprint $table): void {
        $table->uuid('AccountIdentifier')->primary();
        $table->timestamp('ClosedAt')->nullable();
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('Profiles', function (Blueprint $table): void {
        $table->ulid('ProfileIdentifier')->primary();
        $table->uuid('AccountIdentifier');
        $table->string('ProfileName');
        $table->string('ProfileNickname');
        $table->string('ProfileStatus')->default('Active');
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('AuthenticationProviders', function (Blueprint $table): void {
        $table->ulid('AuthenticationProviderIdentifier')->primary();
        $table->string('ProviderFriendlyIdentifier')->unique();
        $table->string('ProviderState')->default('PublicAvailable');
        $table->boolean('bCanUserLoginWithProvider');
    });
    $schema->create('AttachedAuthenticationProviders', function (Blueprint $table): void {
        $table->ulid('AttachedAuthenticationProviderIdentifier')->primary();
        $table->uuid('AuthenticatableIdentifier');
        $table->ulid('AuthenticationProviderIdentifier');
        $table->longText('ProviderData')->nullable();
        $table->string('ProviderState');
        $table->boolean('bIsPrimary')->default(false);
    });
    $schema->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName')->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->text('AttachableDataDescription')->nullable();
        $table->string('AttachableForType');
        $table->string('AccessType');
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
    });
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230616_create_attached_data_table.php',
            '2026_05_18_230621_create_issued_tokens_table.php',
            '2026_11_02_184811_create_email_identities_table.php',
            '2026_11_02_184813_add_account_email_attachment.php',
            '2026_11_02_184814_create_password_reset_tokens_table.php',
            '2026_05_18_230617_create_temporarily_attached_data_table.php',
            '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
            '2026_11_29_020000_add_authentication_challenge_progress_to_temporarily_attached_data.php',
            '2026_11_29_030000_move_provider_credentials_to_attached_data.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });

    Http::preventStrayRequests();
    Http::fake(['https://gateway.fixture/providers/v1/verify' => function (Request $request) {
        expect($request->method())->toBe('POST')
            ->and($request->header('Authorization'))->toBe(['Bearer '.$this->gatewayToken])
            ->and(array_keys($request->data()))->toBe(['provider_id', 'fields']);

        if ($this->gatewayReplies !== []) {
            return array_shift($this->gatewayReplies);
        }

        $fields = $request['fields'];
        expect($fields['contract_version'])->toBe('credential.v1');
        $document = json_decode($fields['credential_document'], true);
        if ($request['provider_id'] === ProviderVerificationClient::PASSWORD) {
            expect(array_keys($fields))->toBe(['contract_version', 'credential_document', 'password']);
            $verified = isset($document['password_hash']) && Hash::check($fields['password'], $document['password_hash']);

            return Http::response(['verified' => $verified, 'replacement_document' => null]);
        }

        expect($request['provider_id'])->toBe(ProviderVerificationClient::TOTP)
            ->and(array_keys($fields))->toBe(['contract_version', 'credential_document', 'code'])
            ->and($document['secret'])->toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        $timestep = intdiv(time(), 30);
        $verified = $fields['code'] === $this->totpFixture && $timestep > ($document['last_accepted_timestep'] ?? -1);
        $document['last_accepted_timestep'] = $timestep;

        return Http::response(['verified' => $verified, 'replacement_document' => $verified ? json_encode($document, JSON_THROW_ON_ERROR) : null]);
    }]);
});

afterEach(function (): void {
    unlink($this->gatewayCredentialFile);
});

function novaIdClient(): array
{
    $id = (string) Str::uuid();
    $secret = Str::random(48);
    DB::connection('AuthConnection')->table('OAuthClients')->insert([
        'OAuthClientIdentifier' => $id, 'ClientSecretHash' => Hash::make($secret), 'IsActive' => true,
    ]);

    return [$id, $secret];
}

function novaIdPasswordAccount(string $password): array
{
    $identity = (string) Str::uuid();
    $provider = (string) Str::ulid();
    $email = 'verified-account@example.test';
    $database = DB::connection('AuthConnection');
    $database->table('Authenticatable')->insert(['AuthenticatableIdentifier' => $identity, 'AuthenticatableType' => 'Account']);
    $database->table('Accounts')->insert(['AccountIdentifier' => $identity]);
    app(EmailAddressRegistry::class)->addVerifiedEmail($identity, $email, now());
    $database->table('AuthenticationProviders')->insert([
        'AuthenticationProviderIdentifier' => $provider,
        'ProviderFriendlyIdentifier' => 'com.epicnova.authentication_provider.password',
        'LoginFactorStage' => 'Primary',
        'LoginFactorChannel' => 'Password',
        'bCanUserLoginWithProvider' => true,
    ]);
    $attachment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $identity,
        'AuthenticationProviderIdentifier' => $provider,
        'ProviderState' => 'Verified',
    ]);
    app(ProviderCredentialAttachments::class)->replace($attachment, null, json_encode([
        'version' => 1, 'password_hash' => Hash::make($password),
    ], JSON_THROW_ON_ERROR));

    return [$identity, $email];
}

function novaIdStartPayload(string $email, string $client): array
{
    return ['provider_id' => 'com.epicnova.authentication_provider.password', 'identifier' => $email, 'client_id' => $client, 'intent' => 'sign_in'];
}

test('validates the provider-owned enrollment result without enlarging the confirmation response budget', function () {
    $binding = Str::random(43);
    $pending = '{"sealed":"fixture"}';
    $replacement = '{"version":1,"secret":"fixture"}';
    $qr = ['size' => 69, 'modules' => str_repeat('01', 2380).'0'];
    $responses = [
        ['pending_document' => $pending, 'expires_in' => 900, 'qr' => $qr],
        ['pending_document' => $pending, 'expires_in' => 900, 'qr' => ['size' => 69, 'modules' => $qr['modules'].'1']],
        ['verified' => true, 'replacement_document' => $replacement],
        ['verified' => false, 'replacement_document' => null],
        ['verified' => true, 'replacement_document' => $replacement, 'padding' => str_repeat('x', 3000)],
    ];
    Http::fake(['https://gateway.fixture/providers/v1/action' => function (Request $request) use ($binding, &$responses) {
        $fields = (array) $request['fields'];
        expect($request['provider_id'])->toBe(ProviderVerificationClient::TOTP)
            ->and($fields['enrollment_binding'])->toBe($binding);

        return Http::response(array_shift($responses));
    }]);
    $client = app(ProviderVerificationClient::class);
    expect($client->beginTotpEnrollment($binding, 'Enrollment fixture')['qr'])->toBe($qr);
    expect(fn () => $client->beginTotpEnrollment($binding, 'Enrollment fixture'))->toThrow(ProviderVerificationUnavailable::class);
    expect($client->confirmTotpEnrollment($binding, $pending, '123456'))->toBe($replacement)
        ->and($client->confirmTotpEnrollment($binding, $pending, '123456'))->toBeNull();
    expect(fn () => $client->confirmTotpEnrollment($binding, $pending, '123456'))->toThrow(ProviderVerificationUnavailable::class);
});

test('advertises the active password provider and conditional second factor only', function () {
    $this->getJson('/api/v1/authentication/bootstrap')->assertOk()
        ->assertJsonPath('sign_in.enabled', true)
        ->assertJsonPath('sign_in.generic_provider_options', ['com.epicnova.authentication_provider.password'])
        ->assertJsonPath('registration.enabled', false)
        ->assertJsonPath('rendering.allows_executable_content', false);
    $this->getJson('/api/v1/authentication-providers/contracts')->assertOk()
        ->assertJsonCount(2, 'providers')
        ->assertJsonPath('providers.0.steps.0.fields.0.masked', true)
        ->assertJsonPath('security.replay_protection.submission_nonce_required', true);
});

test('direct API lists primary contracts without revealing enrollment and checks the selected provider', function () {
    $password = ' '.Str::random(24).' ';
    [, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    $discovery = ['identifier' => $email, 'client_id' => $client];
    $options = $this->postJson('/api/v1/authentication/challenges', $discovery)->assertOk()
        ->assertJsonPath('status', 'select_provider')
        ->assertJsonPath('providers.0.id', ProviderVerificationClient::PASSWORD)
        ->assertJsonPath('providers.0.steps.0.fields.0.id', 'password')
        ->assertJsonCount(1, 'providers')->json('providers');
    $this->postJson('/api/v1/authentication/challenges', ['identifier' => 'unassigned@example.test'] + $discovery)
        ->assertOk()->assertJsonPath('providers', $options);
    $this->postJson('/api/v1/authentication/challenges', $discovery + ['provider_id' => ProviderVerificationClient::TOTP])
        ->assertUnprocessable();
    $start = $this->postJson('/api/v1/authentication/challenges', $discovery + ['provider_id' => ProviderVerificationClient::PASSWORD])
        ->assertCreated()->assertJsonPath('expires_in', 900)->json();
    $this->postJson('/api/v1/authentication/challenges/'.$start['challenge_id'].'/steps/password', [
        'client_id' => $client, 'submission_nonce' => $start['submission_nonce'],
        'provider' => ['id' => ProviderVerificationClient::PASSWORD, 'fields' => ['password' => $password]],
    ])->assertOk()->assertJsonPath('status', 'complete')->assertJsonStructure(['authorization_code']);
});

test('completes a verified password sign in and binds the one-time identity exchange to its OAuth client', function () {
    $password = ' '.Str::random(24).' ';
    [$account, $email] = novaIdPasswordAccount($password);
    [$client, $secret] = novaIdClient();
    [$otherClient, $otherSecret] = novaIdClient();
    $headers = ['User-Agent' => 'Nova ID integration fixture'];
    $start = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client), $headers)
        ->assertCreated()->assertJsonPath('step.id', 'password')->json();
    $step = '/api/v1/authentication/challenges/'.$start['challenge_id'].'/steps/password';
    $submission = ['client_id' => $client, 'submission_nonce' => $start['submission_nonce'], 'fields' => ['password' => $password]];
    $complete = $this->postJson($step, $submission, $headers)->assertOk()->assertJsonPath('status', 'complete')->json();
    $this->postJson($step, $submission, $headers)->assertConflict()->assertJsonPath('error.code', 'auth.challenge_consumed');

    $url = '/api/v1/authentication/exchange';
    $payload = ['grant_type' => 'authorization_code', 'code' => $complete['authorization_code'], 'response_mode' => 'identity_only'];
    $this->withBasicAuth($client, $secret)->postJson($url, array_replace($payload, ['response_mode' => 'token']))
        ->assertUnprocessable()->assertJsonValidationErrors('response_mode');
    $this->withBasicAuth($otherClient, $otherSecret)->postJson($url, $payload)->assertBadRequest()
        ->assertJsonPath('error.code', 'auth.invalid_authorization_code');
    $this->withBasicAuth($client, $secret)->postJson($url, $payload)->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertJsonPath('response_mode', 'identity_only')
        ->assertJsonPath('identity.authenticatable_id', $account)
        ->assertJsonPath('identity.account_id', $account)
        ->assertJsonPath('identity.email', $email)
        ->assertJsonPath('identity.email_verified', true)
        ->assertJsonMissingPath('access_token')
        ->assertJsonMissingPath('refresh_token');
    $this->postJson($url, $payload)->assertBadRequest()->assertJsonPath('error.code', 'auth.invalid_authorization_code');
});

test('retains no sign-in success for an unknown identity or a closed Account', function () {
    $password = Str::random(24);
    [$account, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    DB::connection('AuthConnection')->table('Accounts')->where('AccountIdentifier', $account)->update(['ClosedAt' => now()]);

    foreach ([$email, 'unknown-account@example.test'] as $identifier) {
        $state = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($identifier, $client))
            ->assertCreated()->assertJsonPath('step.id', 'password')->json();
        $this->postJson('/api/v1/authentication/challenges/'.$state['challenge_id'].'/steps/password', [
            'client_id' => $client, 'submission_nonce' => $state['submission_nonce'], 'fields' => ['password' => $password],
        ])->assertUnauthorized()->assertJsonPath('error.code', 'auth.invalid_credentials')->assertJsonMissingPath('authorization_code');
    }
});

test('prevents legacy login from proxying challenge credentials', function () {
    $password = Str::random(24);
    [$account] = novaIdPasswordAccount($password);
    Http::preventStrayRequests();
    $this->postJson('/api/v1/authentication/login', [
        'authenticatable_identifier' => $account,
        'provider_identifier' => 'com.epicnova.authentication_provider.password',
        'input' => $password,
    ])->assertForbidden();
    Http::assertNothingSent();
});

test('requires an enrolled second factor and consumes its timestep across challenges', function () {
    $password = Str::random(24);
    [$account, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    $provider = (string) Str::ulid();
    $database = DB::connection('AuthConnection');
    $database->table('AuthenticationProviders')->insert([
        'AuthenticationProviderIdentifier' => $provider,
        'ProviderFriendlyIdentifier' => 'com.epicnova.authentication_provider.totp',
        'LoginFactorStage' => 'Secondary',
        'LoginFactorChannel' => 'Authenticator',
        'bCanUserLoginWithProvider' => true,
    ]);
    $attachment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account,
        'AuthenticationProviderIdentifier' => $provider,
        'ProviderState' => 'Verified',
    ]);
    app(ProviderCredentialAttachments::class)->replace($attachment, null, json_encode([
        'version' => 1, 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'last_accepted_timestep' => null,
    ], JSON_THROW_ON_ERROR));
    $digest = hash_hmac('sha1', pack('N2', 0, intdiv(time(), 30)), '12345678901234567890', true);
    $offset = ord($digest[19]) & 15;
    $code = sprintf('%06d', (unpack('N', substr($digest, $offset, 4))[1] & 0x7FFFFFFF) % 1000000);
    $this->totpFixture = $code;

    $step = function () use ($email, $client, $password): array {
        $challenge = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
        $path = '/api/v1/authentication/challenges/'.$challenge['challenge_id'].'/steps/';
        $afterPassword = $this->postJson($path.'password', [
            'client_id' => $client, 'submission_nonce' => $challenge['submission_nonce'], 'fields' => ['password' => $password],
        ])->assertOk()->assertJsonPath('step.id', 'totp')
            ->assertJsonPath('providers.0.id', ProviderVerificationClient::TOTP)
            ->assertJsonMissingPath('authorization_code')->json();

        return [$path.'totp', $afterPassword['submission_nonce']];
    };

    [$path, $nonce] = $step();
    $progress = $database->table('TemporarilyAttachedData')->where('AttachedDataType', 'Auth.LoginProgress');
    $pending = $progress->first();
    expect($pending->TemporarilyAttachedData)->not->toContain($account);
    expect($pending->ExpiresAt)->not->toBeNull();
    $this->postJson($path, [
        'client_id' => $client, 'submission_nonce' => $nonce,
        'provider' => ['id' => ProviderVerificationClient::PASSWORD, 'fields' => ['code' => $code]],
    ])->assertConflict()->assertJsonPath('error.code', 'auth.step_not_available');
    $this->postJson($path, [
        'client_id' => $client, 'submission_nonce' => $nonce,
        'provider' => ['id' => ProviderVerificationClient::TOTP, 'fields' => ['code' => $code]],
    ])->assertOk()->assertJsonPath('status', 'complete');
    expect($progress->exists())->toBeFalse();
    [$path, $nonce] = $step();
    $this->postJson($path, ['client_id' => $client, 'submission_nonce' => $nonce, 'fields' => ['code' => $code]])
        ->assertUnauthorized()->assertJsonPath('error.code', 'auth.invalid_code');
    expect($progress->exists())->toBeTrue();
    $this->travel(15)->minutes();
    $this->postJson($path, ['client_id' => $client, 'submission_nonce' => $nonce, 'fields' => ['code' => $code]])
        ->assertGone()->assertJsonPath('error.code', 'auth.challenge_expired');
    expect($progress->exists())->toBeFalse();
});

test('imports legacy credentials once and rejects stale provider updates', function () {
    [$account] = novaIdPasswordAccount(Str::random(24));
    $enrollment = AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)->sole();
    $database = DB::connection('AuthConnection');
    $row = $database->table('AttachedData')->where('AttachedOnIdentifier', $account)
        ->where('AttachedDataType', AttachableData::PROVIDER_CREDENTIALS);
    $row->delete();
    $legacyHash = Hash::make(Str::random(24));
    $enrollment->update(['ProviderData' => json_encode(['password_hash' => $legacyHash], JSON_THROW_ON_ERROR)]);

    $migration = require database_path('migrations/AuthConnection/2026_11_29_030000_move_provider_credentials_to_attached_data.php');
    $migration->up();
    $store = app(ProviderCredentialAttachments::class);
    $imported = $store->read($enrollment);
    expect(json_decode($imported['document'], true))->toBe(['version' => 1, 'password_hash' => $legacyHash])
        ->and($row->value('AttachedData'))->not->toContain($legacyHash);

    $newDocument = json_encode(['version' => 1, 'password_hash' => Hash::make(Str::random(24))], JSON_THROW_ON_ERROR);
    expect($store->replace($enrollment, $imported['revision'], $newDocument))->toBeTrue()
        ->and($store->replace($enrollment, $imported['revision'], $imported['document']))->toBeFalse();
    $migration->up();
    expect($store->read($enrollment)['document'])->toBe($newDocument);
});

test('requires a stored credential even if a provider reports a match without it', function () {
    $timingFixture = Str::random(24);
    [$account, $email] = novaIdPasswordAccount(Str::random(24));
    [$client] = novaIdClient();
    DB::connection('AuthConnection')->table('AttachedData')
        ->where('AttachedOnIdentifier', $account)->where('AttachedDataType', AttachableData::PROVIDER_CREDENTIALS)->delete();
    $this->gatewayReplies = [Http::response(['verified' => true, 'replacement_document' => null])];
    $state = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
    $this->postJson('/api/v1/authentication/challenges/'.$state['challenge_id'].'/steps/password', [
        'client_id' => $client, 'submission_nonce' => $state['submission_nonce'], 'fields' => ['password' => $timingFixture],
    ])->assertUnauthorized()->assertJsonPath('error.code', 'auth.invalid_credentials')->assertJsonMissingPath('authorization_code');
});

test('keeps the same nonce and credential budget when the Gateway is not ready or returns an invalid response', function () {
    $password = Str::random(24);
    [$account, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    config([
        'authentication-providers.security.challenge.maximum_attempts' => 1,
        'authentication-providers.security.rate_limit.attempts' => 1,
    ]);

    $this->gatewayReplies = [
        Http::response(['ready' => false], 202),
        Http::response(['error' => 'provider unavailable'], 503),
        Http::response(['verified' => true, 'replacement_document' => 0], 200),
        Http::response(['verified' => true, 'replacement_document' => null, 'extra' => true], 200),
    ];
    $state = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
    $url = '/api/v1/authentication/challenges/'.$state['challenge_id'].'/steps/password';
    $body = ['client_id' => $client, 'submission_nonce' => $state['submission_nonce'], 'fields' => ['password' => $password]];

    for ($retry = 0; $retry < 4; $retry++) {
        $this->postJson($url, $body)->assertServiceUnavailable()->assertHeader('Retry-After', '1')
            ->assertJsonPath('error.code', 'auth.provider_unavailable')->assertJsonMissingPath('authorization_code');
    }
    config(['authentication-providers.gateway.token_file' => null]);
    $this->postJson($url, $body)->assertServiceUnavailable()->assertJsonMissingPath('authorization_code');
    Http::assertSentCount(4);

    config(['authentication-providers.gateway.token_file' => $this->gatewayCredentialFile]);
    $this->postJson($url, $body)->assertOk()->assertJsonPath('status', 'complete');
    Http::assertSentCount(5);
});

test('fails closed when the verifier credential is absent', function () {
    $password = Str::random(24);
    [, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    config(['authentication-providers.gateway.token_file' => null]);

    $state = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
    $this->postJson('/api/v1/authentication/challenges/'.$state['challenge_id'].'/steps/password', [
        'client_id' => $client, 'submission_nonce' => $state['submission_nonce'], 'fields' => ['password' => $password],
    ])->assertServiceUnavailable()->assertJsonMissingPath('authorization_code');
    Http::assertNothingSent();
});

test('reserves a shared credential budget across distinct challenges', function () {
    $password = Str::random(24);
    [, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    config(['authentication-providers.security.rate_limit.attempts' => 1]);

    $start = novaIdStartPayload($email, $client);
    $first = $this->postJson('/api/v1/authentication/challenges', $start)->assertCreated()->json();
    $second = $this->postJson('/api/v1/authentication/challenges', $start)->assertCreated()->json();
    $url = static fn (array $challenge): string => '/api/v1/authentication/challenges/'.$challenge['challenge_id'].'/steps/password';

    $this->postJson($url($first), [
        'client_id' => $client, 'submission_nonce' => $first['submission_nonce'], 'fields' => ['password' => Str::random(24)],
    ])->assertUnauthorized();
    $this->postJson($url($second), [
        'client_id' => $client, 'submission_nonce' => $second['submission_nonce'], 'fields' => ['password' => $password],
    ])->assertTooManyRequests()->assertJsonPath('error.code', 'auth.rate_limited');
    Http::assertSentCount(1);
});

test('publishes optional recovery metadata only for the Password Provider', function () {
    $path = '/api/v1/authentication-providers/contracts';
    $this->getJson($path)->assertOk()->assertJsonMissingPath('providers.0.recovery');
    config(['authentication-providers.password_recovery.enabled' => true]);
    $this->getJson($path)->assertOk()
        ->assertJsonPath('providers.0.recovery.link.placement', 'password_step_footer')
        ->assertJsonPath('providers.0.recovery.request.step.fields.0.id', 'email')
        ->assertJsonPath('providers.0.recovery.request.step.fields.0.validation.min_length', 3)
        ->assertJsonPath('providers.0.recovery.request.step.fields.0.label_key', 'auth.password_recovery.field.email')
        ->assertJsonPath('providers.0.recovery.complete.step.fields.0.label_key', 'auth.password_recovery.field.password')
        ->assertJsonPath('providers.0.recovery.complete.step.fields.1.label_key', 'auth.password_recovery.field.password_confirmation')
        ->assertJsonPath('providers.0.recovery.complete.step.fields.1.id', 'password_confirmation')
        ->assertJsonMissingPath('providers.1.recovery');
});

test('queues recovery uniformly and invalidates prior authorizations after the attached credential changes', function () {
    $oldPassword = Str::random(24);
    [$account, $email] = novaIdPasswordAccount($oldPassword);
    [$client, $secret] = novaIdClient();
    [$otherClient, $otherSecret] = novaIdClient();

    $callbacks = tempnam(sys_get_temp_dir(), 'nova-reset-callbacks');
    file_put_contents($callbacks, json_encode([
        $client => 'https://portal.example.test/network/login/',
        $otherClient => 'https://novaverse.example.test/login',
    ], JSON_THROW_ON_ERROR));
    config([
        'authentication-providers.password_recovery.enabled' => true,
        'authentication-providers.password_recovery.callbacks_file' => $callbacks,
        'queue.default' => 'redis',
    ]);
    Bus::fake([SendPasswordRecoveryEmail::class]);
    $mail = new ArrayTransport;
    Mail::extend('smtp', static fn () => $mail);
    $providerReady = true;
    $actions = [];
    Http::fake(['https://gateway.fixture/providers/v1/action' => function (Request $request) use (&$actions, &$providerReady) {
        expect($request['provider_id'])->toBe(ProviderVerificationClient::PASSWORD);
        $action = $request['action'];
        $actions[] = $action;
        $fields = (array) $request['fields'];
        if (! $providerReady) {
            return Http::response(['error' => 'provider_unavailable'], 503);
        }
        if ($action === 'recovery.issue') {
            $token = Str::random(43);
            expect(json_decode($request->body())->fields)->toBeInstanceOf(stdClass::class);

            return Http::response(['token' => $token, 'token_digest' => hash('sha256', $token), 'expires_in' => 900]);
        }
        $digest = hash('sha256', $fields['token']);
        if ($action === 'recovery.digest') {
            return Http::response(['token_digest' => $digest]);
        }
        expect($action)->toBe('recovery.prepare_document')->and($fields['expected_digest'])->toBe($digest);

        return Http::response(['valid' => true, 'replacement_document' => json_encode([
            'version' => 1, 'password_hash' => password_hash($fields['password'], PASSWORD_BCRYPT, ['cost' => 12]),
        ], JSON_THROW_ON_ERROR)]);
    }]);

    try {
        $database = DB::connection('AuthConnection');
        $database->table('IssuedTokens')->insert([
            'IssuedTokenJTI' => 'existing-access-fixture',
            'IssuedToAuthenticatable' => $account, 'TokenType' => 'Access', 'TokenPayload' => '{}', 'TokenExpiry' => now()->addHour(),
        ]);
        $challenge = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
        $valid = $this->postJson('/api/v1/authentication/challenges/'.$challenge['challenge_id'].'/steps/password', [
            'client_id' => $client, 'submission_nonce' => $challenge['submission_nonce'], 'fields' => ['password' => $oldPassword],
        ])->assertOk()->json();

        $basePath = '/api/v1/authentication/password/reset';
        $this->postJson($basePath.'/request', ['email' => $email])->assertUnauthorized();
        $request = $this->withBasicAuth($client, $secret)->postJson($basePath.'/request', [
            'email' => $email, 'redirect_uri' => 'https://untrusted.example.test/',
        ])->assertAccepted()->assertExactJson(['status' => 'accepted']);
        $this->postJson($basePath.'/request', ['email' => 'unknown@example.test'])
            ->assertAccepted()->assertExactJson($request->json());
        Bus::assertDispatchedTimes(SendPasswordRecoveryEmail::class, 2);
        foreach (Bus::dispatched(SendPasswordRecoveryEmail::class) as $job) {
            $job->handle(app(PasswordResetService::class));
        }

        expect($mail->messages())->toHaveCount(1);
        $message = $mail->messages()->first()->getOriginalMessage();
        expect($message->getTo()[0]->getAddress())->toBe($email)
            ->and($message->getTextBody())->toContain('https://portal.example.test/network/login/#nova-password-reset=')
            ->not->toContain('untrusted.example.test');
        preg_match('/#nova-password-reset=([A-Za-z0-9_-]{43})/', $message->getTextBody(), $parts);
        $token = $parts[1];
        expect($database->table('PasswordResetTokens')->value('TokenDigest'))->toBe(hash('sha256', $token));
        $newPassword = Str::random(24);
        $body = ['token' => $token, 'password' => $newPassword, 'password_confirmation' => $newPassword];
        $this->withBasicAuth($otherClient, $otherSecret)->postJson($basePath.'/complete', $body)
            ->assertUnprocessable()->assertJsonPath('error.code', 'auth.invalid_reset_link');
        $providerReady = false;
        $this->withBasicAuth($client, $secret)->postJson($basePath.'/complete', $body)
            ->assertServiceUnavailable()->assertJsonPath('error.code', 'auth.provider_unavailable');
        expect($database->table('PasswordResetTokens')->count())->toBe(1)
            ->and($database->table('IssuedTokens')->value('TokenState'))->toBe('Active');
        $providerReady = true;
        $this->withBasicAuth($client, $secret)->postJson($basePath.'/complete', $body)
            ->assertOk()->assertExactJson(['status' => 'reset']);
        $this->postJson($basePath.'/complete', $body)
            ->assertUnprocessable()->assertJsonPath('error.code', 'auth.invalid_reset_link');

        expect($database->table('PasswordResetTokens')->count())->toBe(0)
            ->and($database->table('IssuedTokens')->value('TokenState'))->toBe('Revoked')
            ->and($actions)->toBe(['recovery.issue', 'recovery.digest', 'recovery.digest', 'recovery.digest', 'recovery.prepare_document', 'recovery.digest']);
        $this->postJson('/api/v1/authentication/exchange', [
            'grant_type' => 'authorization_code', 'code' => $valid['authorization_code'], 'response_mode' => 'identity_only',
        ])->assertBadRequest()->assertJsonPath('error.code', 'auth.invalid_authorization_code');

        $newChallenge = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
        $this->postJson('/api/v1/authentication/challenges/'.$newChallenge['challenge_id'].'/steps/password', [
            'client_id' => $client, 'submission_nonce' => $newChallenge['submission_nonce'], 'fields' => ['password' => $newPassword],
        ])->assertOk()->assertJsonPath('status', 'complete');
    } finally {
        unlink($callbacks);
    }
});

test('requires Auth-owned attached verification even when the lookup index claims the email is verified', function () {
    $password = Str::random(24);
    [$account, $email] = novaIdPasswordAccount($password);
    [$client] = novaIdClient();
    DB::connection('AuthConnection')->table('AttachedData')->where('AttachedOnIdentifier', $account)->delete();
    $state = $this->postJson('/api/v1/authentication/challenges', novaIdStartPayload($email, $client))->assertCreated()->json();
    $this->postJson('/api/v1/authentication/challenges/'.$state['challenge_id'].'/steps/password', [
        'client_id' => $client, 'submission_nonce' => $state['submission_nonce'], 'fields' => ['password' => $password],
    ])->assertUnauthorized()->assertJsonMissingPath('authorization_code');
});
