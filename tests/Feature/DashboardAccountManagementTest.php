<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Services\BearerTokenService;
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
        ->assertJsonPath('notes.0.AccountNoteIdentifier', $note)->assertJsonPath('notes.0.Note', 'Review scheduled.');
    $this->deleteJson($accounts.'/delete-note', ['note_identifier' => $note])->assertOk();
});
