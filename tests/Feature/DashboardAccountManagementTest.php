<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Services\AuthDashboardSchema;
use App\Services\BearerTokenService;
use App\Services\DashboardSchemaPublication;
use App\Services\EndpointSchemaManifest;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

test('the dashboard can bind real account profiles and notes to the selected Account', function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230608_create_accounts_table.php',
            '2026_05_18_230609_create_profiles_table.php',
            '2026_05_18_230626_create_account_notes_table.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
        Schema::table('Accounts', fn (Blueprint $table) => $table->unique('AccountIdentifier'));
    });
    $account = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
    Account::query()->create(['AccountIdentifier' => $account, 'Region' => 'Europe']);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('dashboard-member')->andReturn(['Roles' => []]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('dashboard-admin')->andReturn(['Roles' => ['com.epicnova.roles.admin']]);
    $profiles = '/api/v1/profiles';
    $accounts = '/api/v1/accounts';
    $profile = ['account_identifier' => $account, 'profile_name' => 'Control', 'profile_hashtag_identifier' => '0001'];

    $this->withToken('dashboard-member')->postJson($profiles, $profile)->assertForbidden();
    $this->withToken('dashboard-admin')->getJson($accounts.'/list')->assertOk()->assertJsonPath('data.0.Identifier', $account);
    $this->postJson($profiles, [...$profile, 'profile_hashtag_identifier' => 'bad'])->assertUnprocessable();
    $profileId = $this->postJson($profiles, $profile)->assertCreated()->assertJsonPath('profile.ProfileNickname', 'Control')
        ->json('profile.ProfileIdentifier');
    expect(Str::isUlid($profileId))->toBeTrue();
    $this->patchJson($profiles.'/'.$profileId, ['profile_nickname' => 'Control Operator'])
        ->assertOk()->assertJsonPath('profile.ProfileNickname', 'Control Operator');
    $this->getJson($profiles.'/list?account_identifier='.$account)->assertOk()->assertJsonPath('profiles.0.ProfileIdentifier', $profileId);
    $this->deleteJson($profiles.'/'.$profileId)->assertOk();

    $note = $this->postJson($accounts.'/create-note', ['account_identifier' => $account, 'note' => 'Review scheduled.'])
        ->assertCreated()->assertJsonPath('note.Note', 'Review scheduled.')->json('note.AccountNoteIdentifier');
    expect(Str::isUlid($note))->toBeTrue();
    $this->putJson($accounts.'/update-note', ['note_identifier' => $note, 'note' => 'Review complete.'])
        ->assertOk()->assertJsonPath('note.Note', 'Review complete.');
    $this->getJson($accounts.'/list-notes?account_identifier='.$account)->assertOk()
        ->assertJsonPath('notes.0.AccountNoteIdentifier', $note)->assertJsonPath('notes.0.Note', 'Review complete.');
    $this->deleteJson($accounts.'/delete-note', ['note_identifier' => $note])->assertOk();
});

test('the Auth schema publishes safe contextual columns for attached sign-in methods', function (): void {
    $projection = DashboardSchemaPublication::project(
        AuthDashboardSchema::document(),
        array_keys(EndpointSchemaManifest::contracts()),
    );
    $accounts = collect($projection['sections'])->firstWhere('id', 'accounts');
    $panel = collect($accounts['operations'])->firstWhere('operation', 'authentication-providers.attachments.list');

    expect($panel['kind'])->toBe('detail')
        ->and($panel['label'])->toBe('Sign-in methods')
        ->and($panel['bindings'])->toBe(['authenticatable_identifier' => 'Identifier'])
        ->and($panel['accountPanel']['description'])->toContain('account settings')
        ->and($panel['accountPanel']['selfService'])->toBe('account-settings')
        ->and(array_column($panel['columns'], 'key'))->toBe([
            'authentication_provider.ProviderFriendlyIdentifier', 'ProviderState', 'bIsPrimary',
        ]);
});

test('an administrator can inspect sign-in methods while account credential changes require verified enrollment', function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230610_create_authentication_providers_table.php',
            '2026_05_18_230611_create_attached_authentication_providers_table.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });
    $account = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
    $provider = AuthenticationProvider::query()->create([
        'AuthenticationProviderIdentifier' => (string) Str::ulid(),
        'ProviderFriendlyIdentifier' => 'com.epicnova.authentication_provider.totp',
        'ProviderDescription' => 'Authenticator app',
    ]);
    $attachment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account,
        'AuthenticationProviderIdentifier' => $provider->getKey(),
        'ProviderState' => 'Verified',
        'ProviderData' => 'fixture-credential-document',
    ]);
    $tokens = $this->mock(BearerTokenService::class);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('dashboard-member')->andReturn(['Roles' => []]);
    $tokens->shouldReceive('resolvePayloadFromBearer')->with('dashboard-admin')->andReturn(['Roles' => ['com.epicnova.roles.admin']]);

    $root = '/api/v1/authentication-providers';
    $list = $root.'/index-attached?authenticatable_identifier='.$account;
    $this->withToken('dashboard-member')->getJson($list)->assertForbidden();
    $this->withToken('dashboard-admin')->getJson($list)->assertOk()
        ->assertJsonPath('attached_providers.0.authentication_provider.ProviderFriendlyIdentifier', $provider->ProviderFriendlyIdentifier)
        ->assertJsonPath('attached_providers.0.ProviderState', 'Verified')
        ->assertJsonMissingPath('attached_providers.0.ProviderData');

    $this->postJson($root.'/attach', [
        'authenticatable_identifier' => $account, 'provider_identifier' => $provider->getKey(),
    ])->assertConflict();
    $this->putJson($root.'/update-attachment', [
        'attachment_id' => $attachment->getKey(), 'provider_state' => 'Disabled',
    ])->assertConflict();
    $this->deleteJson($root.'/detach', ['attachment_id' => $attachment->getKey()])->assertConflict();
    expect($attachment->fresh()->ProviderState)->toBe('Verified');

    $application = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $application, 'AuthenticatableType' => 'Application']);
    $applicationAttachment = $this->postJson($root.'/attach', [
        'authenticatable_identifier' => $application, 'provider_identifier' => $provider->getKey(),
    ])->assertCreated()->assertJsonPath('attached.ProviderState', 'Unverified')->json('attached.AttachedAuthenticationProviderIdentifier');
    expect(Str::isUlid($applicationAttachment))->toBeTrue();
    $this->putJson($root.'/update-attachment', [
        'attachment_id' => $applicationAttachment, 'provider_state' => 'Disabled',
    ])->assertOk()->assertJsonPath('attached.ProviderState', 'Disabled');
    $this->deleteJson($root.'/detach', ['attachment_id' => $applicationAttachment])->assertOk();
});
