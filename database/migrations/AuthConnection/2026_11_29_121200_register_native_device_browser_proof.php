<?php

use App\Services\Authentication\AccountSettingsTickets;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')->insertOrIgnore([
            'AttachableDataName' => AccountSettingsTickets::DEVICE_APPROVAL,
            'AttachableForType' => 'Account',
            'AccessType' => 'NoAccess',
        ]);
    }

    public function down(): void
    {
        DB::connection($this->getConnection())->table('AttachableData')
            ->where('AttachableDataName', AccountSettingsTickets::DEVICE_APPROVAL)->delete();
    }
};
