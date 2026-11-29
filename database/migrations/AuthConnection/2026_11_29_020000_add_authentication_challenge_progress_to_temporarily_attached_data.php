<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        Schema::connection('AuthConnection')->table('TemporarilyAttachedData', function (Blueprint $table): void {
            $table->char('AuthenticationChallengeHash', 64)->nullable();
            $table->unique(['AttachedDataType', 'AuthenticationChallengeHash'], 'TemporaryAttachmentChallengeUnique');
        });

        DB::connection('AuthConnection')->table('AttachableData')->insertOrIgnore([
            'AttachableDataName' => 'Auth.LoginProgress',
            'AttachableForType' => 'Authenticatable',
            'AccessType' => 'NoAccess',
        ]);
    }

    public function down(): void
    {
        DB::connection('AuthConnection')->table('TemporarilyAttachedData')
            ->where('AttachedDataType', 'Auth.LoginProgress')
            ->whereNotNull('AuthenticationChallengeHash')
            ->delete();

        Schema::connection('AuthConnection')->table('TemporarilyAttachedData', function (Blueprint $table): void {
            $table->dropUnique('TemporaryAttachmentChallengeUnique');
            $table->dropColumn('AuthenticationChallengeHash');
        });
    }
};
