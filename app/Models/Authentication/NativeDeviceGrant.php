<?php

namespace App\Models\Authentication;

use Illuminate\Database\Eloquent\Model;

final class NativeDeviceGrant extends Model
{
    protected $connection = 'AuthConnection';

    protected $table = 'NativeDeviceGrants';

    protected $primaryKey = 'DeviceCodeHash';

    protected $keyType = 'string';

    public $incrementing = false;

    public $timestamps = false;

    protected $guarded = [];

    protected $hidden = ['DeviceCodeHash', 'UserCodeHash', 'CodeChallenge', 'PortalTokenIdentifier'];

    protected function casts(): array
    {
        return [
            'PollInterval' => 'integer',
            'bHasPolled' => 'boolean',
            'NextPollAt' => 'immutable_datetime',
            'ExpiresAt' => 'immutable_datetime',
        ];
    }
}
