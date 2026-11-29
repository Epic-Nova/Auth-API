<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'RestrictionsConnection';

    public function up(): void
    {
        Schema::connection($this->getConnection())->table('Shards', function (Blueprint $table): void {
            $table->string('PublicRoutePrefix', 32)->nullable()->unique('Shards_PublicRoutePrefix_UI');
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->table('Shards', function (Blueprint $table): void {
            $table->dropUnique('Shards_PublicRoutePrefix_UI');
            $table->dropColumn('PublicRoutePrefix');
        });
    }
};
