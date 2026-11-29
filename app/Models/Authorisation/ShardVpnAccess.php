<?php

namespace App\Models\Authorisation;

enum ShardVpnAccess: string
{
    case PublicNetwork = 'public';
    case PrivateNetwork = 'private';
    case BothNetworks = 'both';
}
