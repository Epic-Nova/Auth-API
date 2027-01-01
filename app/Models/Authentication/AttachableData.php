<?php

namespace App\Models\Authentication;

use App\Traits\Relations\AttachableDataRelationsTrait;
use Database\Factories\AttachableDataFactory;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

#[UseFactory(AttachableDataFactory::class)]
class AttachableData extends Model
{
    use AttachableDataRelationsTrait;
    use HasFactory;

    protected $connection = 'AuthConnection';

    protected $table = 'AttachableData';

    protected $primaryKey = 'AttachableDataName';

    protected $keyType = 'string';

    public $incrementing = false;

    public const string CREATED_AT = 'CreatedAt';

    public const string UPDATED_AT = 'UpdatedAt';

    public const string ENDPOINT_DISCOVERY_PREFIX = 'api.discovery.';

    public const string APPLICATION_ENDPOINT_SCHEMA = self::ENDPOINT_DISCOVERY_PREFIX.'application-v1';

    public const string IDENTITY_PREFIX = 'auth.identity.';

    public const string ACCOUNT_EMAIL = self::IDENTITY_PREFIX.'email';

    public const string CREDENTIAL_PREFIX = 'auth.credential.';

    public const string PROVIDER_CREDENTIALS = self::CREDENTIAL_PREFIX.'providers-v1';

    public const string VPN_PROFILE = self::CREDENTIAL_PREFIX.'vpn-profile-v1';

    public const string LOGIN_PROGRESS = 'Auth.LoginProgress';

    public const string PACKAGE_REGISTRY_PREFIX = 'package.registry.';

    public const string PACKAGE_CATALOG = self::PACKAGE_REGISTRY_PREFIX.'catalog-v1';

    public const string PACKAGE_STORAGE = self::PACKAGE_REGISTRY_PREFIX.'storage-v1';

    public const string PACKAGE_INSTANCE_PINS = self::PACKAGE_REGISTRY_PREFIX.'instance-pins-v1';

    public const string INBOX_PREFIX = 'novaverse.inbox.';

    public const string INBOX_MESSAGE = self::INBOX_PREFIX.'message-v1';

    public const string INBOX_REPLY = self::INBOX_PREFIX.'reply-v1';

    public const int INBOX_LIMIT = 524288;

    public const array RESERVED_PREFIXES = [self::ENDPOINT_DISCOVERY_PREFIX, self::IDENTITY_PREFIX, self::CREDENTIAL_PREFIX, 'auth.loginprogress', self::PACKAGE_REGISTRY_PREFIX, self::INBOX_PREFIX];

    protected $guarded = ['EndpointDiscoveryMetadata'];

    protected $hidden = ['EndpointDiscoveryMetadata'];

    public function allowsTarget(AttachmentTarget $target): bool
    {
        return in_array($target->value, explode(',', (string) $this->AttachableForType), true);
    }

    #[Scope]
    protected function forTarget(Builder $query, AttachmentTarget $target): void
    {
        $type = $target->value;

        $query->where(fn (Builder $definitions) => $definitions
            ->where('AttachableForType', $type)
            ->orWhere('AttachableForType', 'like', $type.',%')
            ->orWhere('AttachableForType', 'like', '%,'.$type.',%')
            ->orWhere('AttachableForType', 'like', '%,'.$type));
    }

    #[Scope]
    protected function generic(Builder $query): void
    {
        foreach (self::RESERVED_PREFIXES as $prefix) {
            $query->whereLike('AttachableDataName', $prefix.'%', not: true);
        }
    }

    protected function casts(): array
    {
        return [
            'bIsUnique' => 'boolean',
            'bCanHaveMultiple' => 'boolean',
            'bInvertSafeList' => 'boolean',
            'bUseSafeList' => 'boolean',
            'CreatedAt' => 'datetime',
            'UpdatedAt' => 'datetime',
        ];
    }
}
