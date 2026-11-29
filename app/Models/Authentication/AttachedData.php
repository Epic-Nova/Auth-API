<?php

namespace App\Models\Authentication;

use App\Traits\Relations\AttachedDataRelationsTrait;
use Database\Factories\AttachedDataFactory;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

#[UseFactory(AttachedDataFactory::class)]
class AttachedData extends Model
{
    use AttachedDataRelationsTrait;
    use HasFactory;
    use HasUlids;

    protected $connection = 'AuthConnection';

    protected $table = 'AttachedData';

    protected $primaryKey = 'AttachedDataIdentifier';

    protected $keyType = 'string';

    public $incrementing = false;

    public const string CREATED_AT = 'CreatedAt';

    public const string UPDATED_AT = 'UpdatedAt';

    protected $guarded = [];

    protected function casts(): array
    {
        return [
            'bIsPrimary' => 'boolean',
            'CreatedAt' => 'datetime',
            'UpdatedAt' => 'datetime',
        ];
    }
}
