<?php

namespace App\Models\Authentication;

use App\Traits\Relations\TemporarilyAttachedDataRelationsTrait;
use Database\Factories\TemporarilyAttachedDataFactory;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

#[UseFactory(TemporarilyAttachedDataFactory::class)]
class TemporarilyAttachedData extends Model
{
    use HasFactory;
    use HasUlids;
    use TemporarilyAttachedDataRelationsTrait;

    protected $connection = 'AuthConnection';

    protected $table = 'TemporarilyAttachedData';

    protected $primaryKey = 'TemporarilyAttachedDataIdentifier';

    protected $keyType = 'string';

    public $incrementing = false;

    public $timestamps = false;

    public const string HIDE_LOGIN_PROGRESS = 'hide-login-progress';

    protected $guarded = ['AuthenticationChallengeHash'];

    protected $hidden = ['AuthenticationChallengeHash'];

    protected static function booted(): void
    {
        static::addGlobalScope(self::HIDE_LOGIN_PROGRESS, function (Builder $query): void {
            $query->whereLike($query->qualifyColumn('AttachedDataType'), 'auth.loginprogress', not: true);
        });
    }

    protected function casts(): array
    {
        return [
            'ExpiresAt' => 'datetime',
            'CreatedAt' => 'datetime',
        ];
    }
}
