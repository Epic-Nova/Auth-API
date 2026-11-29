<?php

use App\Models\Authentication\AttachableData;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

test('seeds private package registry definitions for servers across a rollback and rerun', function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    DB::purge('AuthConnection');
    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName')->primary();
        $table->string('AttachableDataCategory');
        $table->string('AttachableDataDescription');
        $table->string('AttachableForType');
        $table->string('AccessType');
        $table->boolean('bCanHaveMultiple');
        $table->integer('MaxAllowedCharacters');
    });

    $migration = require database_path('migrations/AuthConnection/2026_11_29_150100_seed_package_registry_attachment_definitions.php');
    $migration->up();
    $migration->down();
    $migration->up();

    $definitions = AttachableData::query()->get()->keyBy('AttachableDataName');
    expect($definitions->keys()->all())->toEqualCanonicalizing([
        AttachableData::PACKAGE_CATALOG,
        AttachableData::PACKAGE_STORAGE,
        AttachableData::PACKAGE_INSTANCE_PINS,
    ])->and(AttachableData::query()->generic()->count())->toBe(0);

    foreach ($definitions as $definition) {
        expect($definition->AttachableForType)->toBe('Server')
            ->and($definition->AccessType)->toBe('NoAccess')
            ->and($definition->bCanHaveMultiple)->toBeFalse();
    }
});
