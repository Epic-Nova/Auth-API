<?php

namespace App\Models\Authentication;

use Illuminate\Database\Eloquent\Builder;

enum AttachmentTarget: string
{
    case Authenticatable = 'Authenticatable';
    case Account = 'Account';
    case Profile = 'Profile';
    case AuthenticationProvider = 'AuthenticationProvider';
    case Server = 'Server';

    public function authQuery(): Builder
    {
        return match ($this) {
            self::Authenticatable => Authenticatable::query(),
            self::Account => Account::query()->whereHas('authenticatable', fn (Builder $query) => $query->where('AuthenticatableType', 'Account')),
            self::Profile => Profile::query()->whereHas('account.authenticatable', fn (Builder $query) => $query->where('AuthenticatableType', 'Account')),
            self::AuthenticationProvider => AuthenticationProvider::query(),
            self::Server => Authenticatable::query()->where('AuthenticatableType', 'Application'),
        };
    }
}
