<?php

namespace App\Models\Authorisation;

use App\Traits\Relations\ShardRelationsTrait;
use Database\Factories\ShardFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

class Shard extends Model
{
    /** @use HasFactory<ShardFactory> */
    use HasFactory;

    use ShardRelationsTrait;

    protected $connection = 'RestrictionsConnection';

    protected $table = 'Shards';

    protected $primaryKey = 'ShardIdentifier';

    protected $keyType = 'string';

    public $incrementing = false;

    public $timestamps = false;

    protected const array RESTRICTED_FIELDS = [
        'ServerAuthenticatableIdentifier',
        'PublicRoutePrefix',
        'InfrastructureVpnAccess',
        'InfrastructureVpnMemberships',
        'bInfrastructureRabbitPublicInbox',
        'bInfrastructureRabbitPrivateQueue',
        'InfrastructureRegistryLocator',
        'InfrastructureScaling',
        'InfrastructureBootstrap',
    ];

    protected $guarded = self::RESTRICTED_FIELDS;

    protected $hidden = self::RESTRICTED_FIELDS;

    public static function validPublicRoutePrefix(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[a-z][a-z0-9-]{0,31}\z/', $value) === 1;
    }

    public function publicRoutePrefix(): ?string
    {
        $prefix = $this->getAttributes()['PublicRoutePrefix'] ?? null;

        return self::validPublicRoutePrefix($prefix) ? $prefix : null;
    }

    public static function supportsRabbitAddress(string $identifier): bool
    {
        return strlen($identifier) <= 111
            && preg_match('/\A[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)*\z/', $identifier) === 1;
    }

    protected function casts(): array
    {
        return [
            'bEnableParentShardInheritance' => 'boolean',
            'bApplicationProgrammingInterface' => 'boolean',
            'bIsActive' => 'boolean',
            'InfrastructureVpnAccess' => ShardVpnAccess::class,
            'InfrastructureVpnMemberships' => 'array',
            'bInfrastructureRabbitPublicInbox' => 'boolean',
            'bInfrastructureRabbitPrivateQueue' => 'boolean',
            'InfrastructureScaling' => 'array',
            'InfrastructureBootstrap' => 'array',
            'CreatedAt' => 'datetime',
        ];
    }
}
