<?php

use App\Models\Authentication\AttachableData;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $definitions = [
            AttachableData::PACKAGE_CATALOG => ['Versioned package metadata and integrity pins on the Registry Server Application.', 1048576],
            AttachableData::PACKAGE_STORAGE => ['Storage provider, public settings and KeyForge references on the Registry Server Application.', 16384],
            AttachableData::PACKAGE_INSTANCE_PINS => ['Desired source and exact package pins for instances of a Server Application.', 262144],
        ];

        $connection = DB::connection($this->getConnection());
        $connection->transaction(function () use ($connection, $definitions): void {
            foreach ($definitions as $name => [$description, $limit]) {
                $existing = $connection->table('AttachableData')->where('AttachableDataName', $name)->lockForUpdate()->first();
                if ($existing !== null && ($existing->AttachableDataCategory !== 'Package Registry'
                    || $existing->AttachableForType !== 'Server' || $existing->AccessType !== 'NoAccess'
                    || (bool) $existing->bCanHaveMultiple)) {
                    throw new RuntimeException('An existing definition conflicts with the package registry.');
                }
                $connection->table('AttachableData')->updateOrInsert(['AttachableDataName' => $name], [
                    'AttachableDataCategory' => 'Package Registry',
                    'AttachableDataDescription' => $description,
                    'AttachableForType' => 'Server',
                    'AccessType' => 'NoAccess',
                    'bCanHaveMultiple' => false,
                    'MaxAllowedCharacters' => $limit,
                ]);
            }
        });
    }

    public function down(): void
    {
        // A schema rollback must preserve version publications and instance pins.
    }
};
