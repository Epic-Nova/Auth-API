<?php

use App\Models\Authentication\AttachableData;
use App\Services\EndpointDiscoveryCatalog;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')->insert([
            'AttachableDataName' => AttachableData::APPLICATION_ENDPOINT_SCHEMA,
            'AttachableDataCategory' => EndpointDiscoveryCatalog::CATEGORY,
            'AttachableDataDescription' => 'Versioned endpoint schemas published by this Auth API on its own Server Application.',
            'AttachableForType' => 'Server',
            'AccessType' => 'NoAccess',
            'bCanHaveMultiple' => false,
            'MaxAllowedCharacters' => 262144,
        ]);
    }

    public function down(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')
            ->where('AttachableDataName', AttachableData::APPLICATION_ENDPOINT_SCHEMA)
            ->where('AttachableDataCategory', EndpointDiscoveryCatalog::CATEGORY)
            ->where('AccessType', 'NoAccess')
            ->delete();
    }
};
