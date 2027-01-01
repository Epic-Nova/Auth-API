<?php

use App\Http\Controllers\v1\SyntheticProbeController;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\Shard;
use App\Services\Authentication\AuthenticationChallengeService;
use App\Services\Authentication\OwnerReservation;
use App\Services\Authentication\ProviderContractRelease;
use App\Services\BearerTokenService;
use App\Services\Health\BoundedHealthCache;
use App\Services\Health\SyntheticProbeClient;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Database\Schema\Grammars\SQLiteGrammar;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Fluent;
use Illuminate\Support\Str;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    $this->probe = (string) Str::uuid();
    $this->owner = (string) Str::uuid();
    $this->secret = bin2hex(random_bytes(32));
    $this->grant = ['grant_type' => 'client_credentials', 'scope' => 'nova.probes.read', 'audience' => 'nova.probes'];
    $this->url = '/api/v1/internal/probes/';
    $this->basic = ['Authorization' => 'Basic '.base64_encode($this->probe.':'.$this->secret)];
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $files = [];
    foreach (['id' => $this->probe, 'token' => $this->secret, 'profile' => openssl_pkey_get_details($key)['key'], 'gateway' => Str::random(43)] as $name => $value) {
        $files[$name] = tempnam(sys_get_temp_dir(), 'synthetic-');
        file_put_contents($files[$name], $value."\n");
    }
    $this->files = $files;
    $providers = ProviderContractRelease::read(base_path('tests/Fixtures/hosted-provider-contracts.json'));
    config([
        'database.default' => 'AuthConnection', 'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database, 'cache.default' => 'array', 'cache.stores.redis.driver' => 'array',
        'infrastructure.auth_shard_identifier' => 'infra.auth-api', 'infrastructure.auth_identity_uuid' => (string) Str::uuid(),
        'infrastructure.auth_profile_key_file' => $files['profile'], 'infrastructure.storage_profile_key_file' => null,
        'infrastructure.probe_client_id_file' => $files['id'], 'infrastructure.probe_client_secret_file' => $files['token'],
        'app.key' => 'base64:'.base64_encode(random_bytes(32)), 'authentication-providers.hosted_packages' => $providers,
        'authentication-providers.providers' => array_map(fn ($package) => $package['contract'], $providers),
        'authentication-providers.gateway.origin' => 'https://gateway.fixture', 'authentication-providers.gateway.token_file' => $files['gateway'],
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'reporter-test'])->all(),
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    $auth = DB::connection('AuthConnection');
    $auth->setSchemaGrammar(new class($auth) extends SQLiteGrammar
    {
        protected function typeSet(Fluent $column): string
        {
            return 'text';
        }
    });
    $this->artisan('infra:install-auth')->assertSuccessful();
    $service = app(OwnerReservation::class);
    $this->email = 'owner@example.test';
    $code = $service->reserve('infra.auth-api', $this->owner, $this->email);
    Http::preventStrayRequests();
    Http::fake(['https://gateway.fixture/providers/v1/action' => Http::response([
        'valid' => true, 'replacement_document' => '{"fixture":"credential"}',
    ])]);
    $this->activate = fn () => $service->claim($this->email, $code, 'fixture-password-only');
});

afterEach(function (): void {
    foreach ($this->files as $file) {
        unlink($file);
    }
});

test('the first owner activates a dedicated client with only short lived read probes', function (): void {
    $this->postJson($this->url.'token', $this->grant, $this->basic)->assertUnauthorized();
    expect(OAuthClient::query()->count())->toBe(0)->and(($this->activate)())->toBeTrue();
    $client = OAuthClient::query()->sole();
    expect($client->getKey())->toBe($this->probe)->and($client->DeveloperOwnerId)->toBe($this->owner)
        ->and($client->AllowedScopes)->toBe([SyntheticProbeClient::SCOPE])
        ->and($client->AllowedAudiences)->toBe([SyntheticProbeClient::AUDIENCE])
        ->and(Authenticatable::query()->findOrFail($this->probe)->ApplicationOwnerAccountIdentifier)->toBeNull()
        ->and(AuthenticatableRoleReference::query()->where('AuthenticatableIdentifier', $this->probe)->count())->toBe(0);
    $this->postJson($this->url.'token', ['scope' => 'portal.network.read'] + $this->grant, $this->basic)->assertBadRequest();
    $this->postJson($this->url.'token', $this->grant, ['Authorization' => 'Basic '.base64_encode($this->probe.':wrong')])->assertUnauthorized();
    $this->postJson('/api/v1/oauth/token', $this->grant, $this->basic)->assertUnauthorized();
    $challenge = app(AuthenticationChallengeService::class);
    expect($challenge->start(null, $this->email, $this->probe, null, null)['status'])->toBe(401)
        ->and($challenge->exchange('unused', $this->probe, $this->secret)['status'])->toBe(401);

    $issued = $this->postJson($this->url.'token', $this->grant, $this->basic)->assertOk()
        ->assertJsonPath('token_type', 'Bearer')->assertJsonPath('scope', 'nova.probes.read')->assertJsonPath('expires_in', 60);
    $token = $issued->json('access_token');
    expect($token)->toMatch('/\A[A-Za-z0-9_-]{43}\z/')->and($issued->getContent())->not->toContain($this->secret, $this->email, $this->owner);
    $headers = ['Authorization' => 'Bearer '.$token];
    $path = $this->url.'auth-api/';
    $this->get($path.'runtime')->assertUnauthorized();
    $this->get($path.'runtime', $this->basic)->assertUnauthorized();
    $this->get($path.'runtime?target=secrets', $headers)->assertBadRequest();
    $this->get($path.'accounts', $headers)->assertNotFound();
    $this->postJson($path.'runtime', [], $headers)->assertMethodNotAllowed();
    $this->getJson('/api/v1/network-admin/server-profiles', $headers)->assertUnauthorized();
    $this->mock(BoundedHealthCache::class)->shouldReceive('ping')->once()->andReturn(true);
    foreach (SyntheticProbeController::CHECKS as $check) {
        $this->get($path.$check, $headers)->assertNoContent();
    }
    Http::assertSentCount(1);
    Shard::query()->whereKey('infra.auth-api')->update(['bIsActive' => false]);
    $this->get($path.'profiles', $headers)->assertNoContent(503);
    $this->get($path.'discovery', $headers)->assertNoContent(503);
    $this->travel(61)->seconds();
    $this->get($path.'runtime', $headers)->assertNoContent(401);
});

test('an existing activated owner can only inspect and revoke their own reporter without developer rights', function (): void {
    config(['infrastructure.probe_client_id_file' => null, 'infrastructure.probe_client_secret_file' => null]);
    expect(($this->activate)())->toBeTrue()->and(OAuthClient::query()->count())->toBe(0);
    config(['infrastructure.probe_client_id_file' => $this->files['id'], 'infrastructure.probe_client_secret_file' => $this->files['token']]);
    $this->artisan('infra:seed-auth --reconcile-owner')->assertSuccessful();
    $this->artisan('infra:seed-auth --reconcile-owner')->assertSuccessful();
    $token = $this->post($this->url.'token', $this->grant, $this->basic)->assertOk()->json('access_token');
    $headers = ['Authorization' => 'Bearer '.$token];
    $this->get($this->url.'auth-api/runtime', $headers)->assertNoContent();
    $other = (string) Str::uuid();
    $unrelated = OAuthClient::query()->sole()->replicate()->forceFill(['OAuthClientIdentifier' => $other, 'ClientName' => 'Unrelated application',
        'AllowedScopes' => ['test'], 'AllowedAudiences' => ['test']]);
    $unrelated->save();
    $owner = ['Authorization' => 'Bearer operator'];
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('operator')->andReturn([
        'jti' => 'portal', 'sub' => ['account_id:'.$this->owner, 'authenticatable_id:'.$this->owner],
        'Roles' => [NetworkApplicationOwnership::ROLE], 'Permissions' => [],
    ]);
    $clients = '/api/v1/oauth-management/clients';
    $record = $clients.'/'.$this->probe;
    $this->getJson($clients, $owner)->assertOk()->assertJsonCount(1, 'data')
        ->assertJsonPath('data.0.client_id', $this->probe)->assertJsonMissingPath('data.0.client_secret');
    $discovery = '/api/v1/discovery/endpoints/oauth-management.clients.';
    $this->getJson($discovery.'update', $owner)->assertOk();
    $this->getJson($discovery.'create', $owner)->assertNotFound();
    $this->getJson($discovery.'delete', $owner)->assertNotFound();
    $this->getJson($clients.'/'.$other, $owner)->assertNotFound();
    $this->postJson($clients, [], $owner)->assertForbidden();
    $this->patchJson($record, ['scopes' => ['portal.network.read']], $owner)->assertForbidden();
    $this->deleteJson($record, [], $owner)->assertForbidden();
    $this->patchJson($record, ['active' => false], $owner)->assertOk()->assertJsonPath('client.active', false);
    $this->get($this->url.'auth-api/runtime', $headers)->assertNoContent(401);
    $this->artisan('infra:seed-auth --reconcile-owner')->assertSuccessful();
    $this->postJson($this->url.'token', $this->grant, $this->basic)->assertUnauthorized();
    $this->patchJson($record, ['active' => true], $owner)->assertForbidden();
    $unrelated->refresh();
    expect($unrelated->IsActive)->toBeTrue();
});

test('neither a foreign client owner nor a changed installation reservation can inherit reporter access', function (): void {
    expect(($this->activate)())->toBeTrue();
    $client = OAuthClient::query()->sole();
    $grant = $this->postJson($this->url.'token', $this->grant, $this->basic)->assertOk();
    $headers = ['Authorization' => 'Bearer '.$grant->json('access_token')];
    $other = (string) Str::uuid();
    $client->forceFill(['DeveloperOwnerId' => $other])->save();
    $this->artisan('infra:seed-auth --reconcile-owner')->assertFailed();
    expect($client->refresh()->DeveloperOwnerId)->toBe($other);
    $this->postJson($this->url.'token', $this->grant, $this->basic)->assertUnauthorized();
    $this->get($this->url.'auth-api/runtime', $headers)->assertNoContent(401);
    $client->forceFill(['DeveloperOwnerId' => $this->owner])->save();
    DB::connection('AuthConnection')->table('OwnerReservations')->where('Singleton', 1)->update(['AccountIdentifier' => $other]);
    $this->get($this->url.'auth-api/runtime', $headers)->assertNoContent(401);
    $this->postJson($this->url.'token', $this->grant, $this->basic)->assertUnauthorized();
    $this->artisan('infra:seed-auth --reconcile-owner')->assertFailed();
    expect($client->refresh()->DeveloperOwnerId)->toBe($this->owner);
});
