<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $schema = Schema::connection($this->connection);
        if (! $schema->hasColumn('NativeDeviceGrants', 'bHasPolled')) {
            $schema->table('NativeDeviceGrants', function (Blueprint $table): void {
                $table->boolean('bHasPolled')->default(false);
            });
        }
        if (! $schema->hasTable('NativeDeviceWaitLocks')) {
            $schema->create('NativeDeviceWaitLocks', function (Blueprint $table): void {
                $table->string('key', 120)->primary();
                $table->string('owner', 64);
                $table->unsignedBigInteger('expiration')->index();
            });
        }
    }

    public function down(): void
    {
        $schema = Schema::connection($this->connection);
        $schema->dropIfExists('NativeDeviceWaitLocks');
        if ($schema->hasColumn('NativeDeviceGrants', 'bHasPolled')) {
            $schema->table('NativeDeviceGrants', function (Blueprint $table): void {
                $table->dropColumn('bHasPolled');
            });
        }
    }
};
