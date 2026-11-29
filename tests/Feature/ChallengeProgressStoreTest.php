<?php

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\TemporarilyAttachedData;
use App\Services\Authentication\ChallengeProgressStore;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function () {
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'foreign_key_constraints' => true,
        ],
    ]);
    DB::purge('AuthConnection');
    Schema::create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableForType');
        $table->string('AccessType');
    });
    foreach ([
        '2026_05_18_230617_create_temporarily_attached_data_table.php',
        '2026_11_29_020000_add_authentication_challenge_progress_to_temporarily_attached_data.php',
    ] as $migration) {
        (require database_path('migrations/AuthConnection/'.$migration))->up();
    }

    $this->store = app(ChallengeProgressStore::class);
    $this->challenge = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $this->state = [
        'authenticatable_identifier' => (string) Str::uuid(),
        'step_id' => 'totp',
        'expires_at' => now()->addMinutes(15)->getTimestamp(),
        'attempts' => 0,
        'submission_nonce_hash' => hash('sha256', random_bytes(32)),
    ];
});

test('login progress is encrypted, tied to its ticket and hidden from generic attachments', function () {
    $this->store->put($this->challenge, $this->state);
    $rows = DB::table('TemporarilyAttachedData');
    $row = $rows->first();
    expect($row->AuthenticationChallengeHash)->toBe(hash('sha256', $this->challenge))
        ->and($row->TemporarilyAttachedData)->not->toContain($this->state['submission_nonce_hash'])
        ->and(AttachableData::query()->generic()->find(AttachableData::LOGIN_PROGRESS))->toBeNull()
        ->and(TemporarilyAttachedData::query()->find($row->TemporarilyAttachedDataIdentifier))->toBeNull()
        ->and($this->store->get($this->challenge))->toBe($this->state);

    $retry = array_replace($this->state, ['attempts' => 1]);
    $this->store->put($this->challenge, $retry);
    expect($rows->count())->toBe(1)
        ->and($this->store->get($this->challenge))->toBe($retry)
        ->and($this->store->get(str_repeat('Z', 43)))->toBeNull();

    $rows->update(['TemporarilyAttachedData' => 'invalid ciphertext']);
    expect($this->store->get($this->challenge))->toBeNull();
    $this->store->forget($this->challenge);
    expect($rows->count())->toBe(0);
});

test('expired login progress cannot be resumed and the scheduled command preserves other temporary data', function () {
    $this->store->put($this->challenge, $this->state);
    $this->store->put(str_repeat('Z', 43), $this->state);
    DB::table('AttachableData')->insert([
        'AttachableDataName' => 'Fixture.Pending',
        'AttachableForType' => 'Authenticatable',
        'AccessType' => 'NeedsAuthentication',
    ]);
    $ordinary = TemporarilyAttachedData::query()->create([
        'AttachedDataType' => 'Fixture.Pending',
        'AttachedOn' => 'Authenticatable',
        'AttachedOnIdentifier' => $this->state['authenticatable_identifier'],
        'TemporarilyAttachedData' => 'ordinary fixture',
        'ExpiresAt' => now()->subMinute(),
    ]);

    $this->travelTo(now()->setTimestamp($this->state['expires_at']));
    expect($this->store->get($this->challenge))->toBeNull();
    expect(DB::table('TemporarilyAttachedData')->count())->toBe(2);
    $this->artisan('nova:prune-authentication-challenges')
        ->expectsOutput('Removed 1 expired second-factor sign-in records and 0 expired account settings tickets.')
        ->assertSuccessful();
    expect(DB::table('TemporarilyAttachedData')->count())->toBe(1)
        ->and(TemporarilyAttachedData::query()->find($ordinary->getKey()))->not->toBeNull();
});

test('a login progress row accepts only verified second-factor state within its maximum lifespan', function () {
    expect(fn () => $this->store->put($this->challenge, array_replace($this->state, ['step_id' => 'password'])))
        ->toThrow(InvalidArgumentException::class)
        ->and(fn () => $this->store->put($this->challenge, array_replace($this->state, ['expires_at' => now()->addMinutes(16)->getTimestamp()])))
        ->toThrow(InvalidArgumentException::class)
        ->and(DB::table('TemporarilyAttachedData')->count())->toBe(0);
});
