<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\Authenticatable;
use App\Services\BearerTokenService;
use Database\Seeders\AttachableDataSeeder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function (): void {
    config([
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true],
    ]);
    DB::purge('AuthConnection');

    // SQLite has no MariaDB SET type. Use its stored string representation.
    Schema::create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName', 64)->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->string('AttachableDataDescription')->nullable();
        $table->string('AttachableForType');
        $table->string('AttachmentPossibility')->default('InSettings');
        $table->string('AccessType')->default('NeedsAuthentication');
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
        $table->string('AuthenticationType')->default('NoAuthenticationNeeded');
        $table->string('MultiFactorAuthenticationType')->default('NoMultiFactorAuthenticationNeeded');
        $table->string('AuthenticationAndOrApprovalOn')->nullable();
        $table->string('ValueMatchType')->default('NoMatchType');
        $table->timestamp('CreatedAt')->useCurrent();
        $table->timestamp('UpdatedAt')->useCurrent();
    });
    foreach ([
        '2026_05_18_230606_create_authenticatable_table.php',
        '2026_05_18_230608_create_accounts_table.php',
        '2026_05_18_230609_create_profiles_table.php',
        '2026_05_18_230610_create_authentication_providers_table.php',
        '2026_05_18_230615_create_attachable_data_states_table.php',
        '2026_05_18_230616_create_attached_data_table.php',
        '2026_05_18_230617_create_temporarily_attached_data_table.php',
    ] as $migration) {
        (require database_path('migrations/AuthConnection/'.$migration))->up();
    }
});

test('seeds only the eight private Account billing address definitions', function (): void {
    $this->seed(AttachableDataSeeder::class);

    $definitions = AttachableData::query()->get()->keyBy('AttachableDataName');
    expect($definitions->keys()->all())->toEqualCanonicalizing([
        'auth.billing-address.first-name',
        'auth.billing-address.last-name',
        'auth.billing-address.address-line-1',
        'auth.billing-address.address-line-2',
        'auth.billing-address.city',
        'auth.billing-address.region',
        'auth.billing-address.postal-code',
        'auth.billing-address.country',
    ])->and(AttachedData::query()->count())->toBe(0);

    foreach ($definitions as $definition) {
        expect($definition->AttachableDataCategory)->toBe('Billing Address')
            ->and($definition->AttachableDataDescription)->not->toBeEmpty()
            ->and($definition->AttachableForType)->toBe('Account')
            ->and($definition->AccessType)->toBe('NeedsAuthentication')
            ->and($definition->AttachmentPossibility)->toBe('InSettings')
            ->and($definition->bCanHaveMultiple)->toBeFalse();
    }
});

test('upgrades existing definitions idempotently and retains attached values on rerun or rollback', function (): void {
    $billing = 'auth.billing-address.address-line-1';
    $catalog = DB::connection('AuthConnection')->table('AttachableData');
    $catalog->insert([
        ['AttachableDataName' => $billing, 'AttachableForType' => 'Account', 'AccessType' => 'PublicAvailable'],
        ['AttachableDataName' => 'custom.field', 'AttachableForType' => 'Profile', 'AccessType' => 'PublicAvailable'],
    ]);
    $value = AttachedData::query()->create([
        'AttachedOn' => 'Account',
        'AttachedOnIdentifier' => (string) Str::uuid(),
        'AttachedDataType' => $billing,
        'AttachedData' => 'Fictional address fixture',
    ]);

    $migration = require database_path('migrations/AuthConnection/2026_11_29_100000_seed_billing_address_attachment_definitions.php');
    $migration->up();
    $seeded = $catalog->orderBy('AttachableDataName')->get()->toArray();
    $migration->up();
    $this->seed(AttachableDataSeeder::class);
    $migration->down();

    expect($catalog->orderBy('AttachableDataName')->get()->toArray())->toEqual($seeded)
        ->and($catalog->count())->toBe(9)
        ->and(AttachableData::query()->findOrFail($billing)->AccessType)->toBe('NeedsAuthentication')
        ->and(AttachableData::query()->findOrFail('custom.field')->AccessType)->toBe('PublicAvailable')
        ->and($value->refresh()->AttachedData)->toBe('Fictional address fixture');
});

test('billing attachments use existing management authorization and require a matching Account for ordinary reads', function (): void {
    $this->seed(AttachableDataSeeder::class);
    $owner = (string) Str::uuid();
    $other = (string) Str::uuid();
    foreach ([$owner, $other] as $account) {
        Authenticatable::query()->create(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
        Account::query()->create(['AccountIdentifier' => $account, 'Region' => 'Europe']);
    }

    $bearer = $this->mock(BearerTokenService::class);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('owner')->andReturn([
        'sub' => ['authenticatable_id:'.$owner, 'account_id:'.$owner],
    ]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('other')->andReturn([
        'sub' => ['authenticatable_id:'.$other, 'account_id:'.$other],
    ]);
    $bearer->shouldReceive('resolvePayloadFromBearer')->with('attachment-manager')->andReturn([
        'Roles' => ['TrustedApplicationsOnly'], 'Permissions' => ['AttachableData.Manage'],
    ]);

    $type = 'auth.billing-address.address-line-1';
    $value = 'Fictional address fixture';
    $attachment = ['AttachedOnIdentifier' => $owner, 'AttachedOn' => 'Account', 'AttachedDataType' => $type, 'AttachedData' => $value];
    $prefix = '/api/v1/attachable-data';
    $lookup = $prefix.'/lookup?'.http_build_query(['AttachableDataName' => $type]);

    $this->withToken('owner')->postJson($prefix.'/attach', $attachment)->assertForbidden();
    $this->withToken('attachment-manager')->postJson($prefix.'/attach', [
        ...$attachment, 'AttachedOn' => 'Profile', 'AttachedOnIdentifier' => (string) Str::ulid(),
    ])->assertUnprocessable()->assertJsonValidationErrors('AttachedOn');
    $this->postJson($prefix.'/attach', $attachment)->assertCreated();
    $this->withToken('owner')->getJson($lookup)->assertOk()->assertJsonPath('attached_data.0.AttachedData', $value);
    $this->withToken('other')->getJson($lookup)->assertOk()->assertJsonPath('attached_data', []);
    $this->withoutToken()->getJson($lookup)->assertNotFound()->assertDontSee($value);
});
