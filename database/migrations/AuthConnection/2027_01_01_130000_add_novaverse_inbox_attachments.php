<?php

use App\Models\Authentication\AttachableData;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    protected $connection = 'AuthConnection';

    public function up(): void
    {
        $database = DB::connection($this->connection);
        $schema = Schema::connection($this->connection);
        $targets = ['Authenticatable', 'Account', 'Profile', 'AuthenticationProvider', 'Server', 'OAuthClient'];

        // Only private client attachments can repeat. The generated index component
        // is constant for every existing target, preserving all prior uniqueness.
        if (! $schema->hasColumn('AttachedData', 'ClientAttachmentSlot')) {
            if ($database->getDriverName() === 'sqlite') {
                $schema->table('AttachedData', function (Blueprint $table) use ($targets): void {
                    $table->enum('AttachedOn', $targets)->default('Authenticatable')->change();
                });
                $schema->table('AttachedData', function (Blueprint $table): void {
                    $table->dropUnique('AttachedData_UI');
                    $table->tinyInteger('ClientAttachmentSlot')->nullable()->virtualAs("CASE WHEN AttachedOn='OAuthClient' THEN NULL ELSE 0 END");
                    $table->unique(['AttachedOnIdentifier', 'AttachedOn', 'AttachedDataType', 'ClientAttachmentSlot'], 'AttachedData_UI');
                });
            } else {
                $types = "'".implode("','", $targets)."'";
                $database->statement("ALTER TABLE AttachableData MODIFY AttachableForType SET($types) NOT NULL");
                $database->statement("ALTER TABLE AttachedData
                    MODIFY AttachedOn ENUM($types) NOT NULL DEFAULT 'Authenticatable',
                    ADD ClientAttachmentSlot TINYINT AS (CASE WHEN AttachedOn='OAuthClient' THEN NULL ELSE 0 END) VIRTUAL,
                    DROP INDEX AttachedData_UI,
                    ADD UNIQUE INDEX AttachedData_UI (AttachedOnIdentifier, AttachedOn, AttachedDataType, ClientAttachmentSlot)");
            }
        }

        $database->transaction(function () use ($database): void {
            foreach ([AttachableData::INBOX_MESSAGE, AttachableData::INBOX_REPLY] as $name) {
                $definition = $database->table('AttachableData')->where('AttachableDataName', $name)->lockForUpdate()->first();
                if ($definition !== null) {
                    if ($definition->AccessType !== 'NoAccess' || $definition->AttachableForType !== 'OAuthClient'
                        || $definition->AttachableDataCategory !== 'NovaVerse Inbox' || ! $definition->bCanHaveMultiple
                        || $definition->MaxAllowedCharacters !== AttachableData::INBOX_LIMIT) {
                        throw new RuntimeException('An existing definition conflicts with the NovaVerse inbox.');
                    }

                    continue;
                }

                $database->table('AttachableData')->insert([
                    'AttachableDataName' => $name,
                    'AttachableDataCategory' => 'NovaVerse Inbox',
                    'AttachableDataDescription' => 'Private encrypted NovaVerse ticket content.',
                    'AttachableForType' => 'OAuthClient',
                    'AccessType' => 'NoAccess',
                    'bCanHaveMultiple' => true,
                    'MaxAllowedCharacters' => AttachableData::INBOX_LIMIT,
                ]);
            }
        });
    }

    public function down(): void
    {
        // Removing the definitions would cascade-delete private correspondence.
    }
};
