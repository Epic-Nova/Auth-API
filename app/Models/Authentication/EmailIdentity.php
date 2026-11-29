<?php

namespace App\Models\Authentication;

use App\Services\Identity\EmailIdentityNormalizer;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

class EmailIdentity extends Model
{
    use HasUlids;

    protected $connection = 'AuthConnection';

    protected $table = 'EmailIdentities';

    protected $primaryKey = 'EmailIdentityIdentifier';

    protected $keyType = 'string';

    public $incrementing = false;

    public const string CREATED_AT = 'CreatedAt';

    public const string UPDATED_AT = 'UpdatedAt';

    protected $guarded = [];

    public function setOriginalEmailAddressAttribute(string $value): void
    {
        $this->attributes['OriginalEmailAddress'] = $value;
        $this->attributes['CanonicalIdentityKey'] = app(EmailIdentityNormalizer::class)
            ->normalize($value)
            ->canonicalIdentityKey;
    }

    protected function casts(): array
    {
        return [
            'bIsPrimary' => 'boolean',
            'VerifiedAt' => 'datetime',
            'CreatedAt' => 'datetime',
            'UpdatedAt' => 'datetime',
        ];
    }
}
