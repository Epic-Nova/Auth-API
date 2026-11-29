<?php

namespace App\Models\Authentication;

use App\Models\Authorisation\Shard;
use Database\Factories\ServerFactory;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Database\Eloquent\Relations\MorphMany;

#[UseFactory(ServerFactory::class)]
class Server extends Shard
{
    protected $primaryKey = 'ServerAuthenticatableIdentifier';

    protected $guarded = ['*'];

    protected $hidden = [...parent::RESTRICTED_FIELDS, 'ShardPublicKey'];

    protected static function booted(): void
    {
        static::addGlobalScope('serverProfile', static function (Builder $query): void {
            $query->whereNotNull('Shards.ServerAuthenticatableIdentifier');
        });
    }

    /** @return BelongsTo<Authenticatable, $this> */
    public function authenticatable(): BelongsTo
    {
        return $this->belongsTo(Authenticatable::class, 'ServerAuthenticatableIdentifier', 'AuthenticatableIdentifier')
            ->where('AuthenticatableType', 'Application');
    }

    /** @return MorphMany<AttachedData, $this> */
    public function attachedData(): MorphMany
    {
        return $this->morphMany(AttachedData::class, 'attachedOn', 'AttachedOn', 'AttachedOnIdentifier')
            ->whereHas('attachableData', fn (Builder $definitions) => $definitions->generic()->forTarget(AttachmentTarget::Server));
    }

    /** @return HasOne<AttachedData, $this> */
    public function endpointSchema(): HasOne
    {
        return $this->hasOne(AttachedData::class, 'AttachedOnIdentifier', 'ServerAuthenticatableIdentifier')
            ->where('AttachedOn', AttachmentTarget::Server->value)
            ->where('AttachedDataType', AttachableData::APPLICATION_ENDPOINT_SCHEMA);
    }

    /** @return MorphMany<TemporarilyAttachedData, $this> */
    public function temporarilyAttachedData(): MorphMany
    {
        return $this->morphMany(TemporarilyAttachedData::class, 'attachedOn', 'AttachedOn', 'AttachedOnIdentifier')
            ->whereHas('attachableData', fn (Builder $definitions) => $definitions->generic()->forTarget(AttachmentTarget::Server));
    }
}
