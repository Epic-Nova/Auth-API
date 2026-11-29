<?php

use App\Services\Authentication\AccountSettingsTickets;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        foreach ([AccountSettingsTickets::ACCESS, AccountSettingsTickets::ENROLLMENT] as $type) {
            DB::connection($this->getConnection())->table('AttachableData')->insertOrIgnore([
                'AttachableDataName' => $type,
                'AttachableForType' => 'Account',
                'AccessType' => 'NoAccess',
            ]);
        }
    }

    public function down(): void
    {
        $database = DB::connection($this->getConnection());
        $types = [AccountSettingsTickets::ACCESS, AccountSettingsTickets::ENROLLMENT];
        $database->table('TemporarilyAttachedData')->whereIn('AttachedDataType', $types)->delete();
        $database->table('AttachableData')->whereIn('AttachableDataName', $types)->delete();
    }
};
