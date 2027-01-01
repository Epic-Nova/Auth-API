<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\BannedAuthenticatable;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/** Website-only proof of a completed login. Never a portal or account-management credential. */
final class NovaVerseTeam
{
    public const DASHBOARD = 'com.epicnova.permissions.novaverse.team-dashboard';

    public const DOWNLOAD = 'com.epicnova.permissions.novaverse.vpn.download-assigned';

    public static function issue(OAuthClient $client, string $subject): ?string
    {
        if ($client->getKey() !== config('services.novaverse_registration_client')
            || ! $client->IsActive || $client->DeveloperOwnerId !== null || ! Str::isUuid($subject)) {
            return null;
        }

        $ticket = Str::random(64);
        $stored = Cache::put('nova-team:'.hash('sha256', $ticket), [
            'client' => $client->getKey(), 'subject' => $subject, 'issued' => now()->timestamp,
        ], now()->addHours(8));

        return $stored ? $ticket : null;
    }

    public static function check(string $client, string $ticket, string $subject): array
    {
        $denied = ['dashboard' => false, 'download' => false, 'recent' => false];
        $proof = Cache::get('nova-team:'.hash('sha256', $ticket));
        if ($client !== config('services.novaverse_registration_client')
            || ($proof['client'] ?? null) !== $client || ($proof['subject'] ?? null) !== $subject
            || ! is_int($proof['issued'] ?? null) || now()->timestamp - $proof['issued'] >= 28800
            || $proof['issued'] > now()->timestamp || BannedAuthenticatable::blocksGlobalAccess($subject)) {
            return $denied;
        }
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn ($query) => $query->whereNull('ClosedAt'))->find($subject);
        if (! $identity) {
            return $denied;
        }
        $permissions = app(PortalAccountAccess::class)->privileges($identity)['Permissions'];
        $dashboard = in_array(self::DASHBOARD, $permissions, true);

        return [
            'dashboard' => $dashboard,
            'download' => $dashboard && in_array(self::DOWNLOAD, $permissions, true),
            'recent' => $dashboard && now()->timestamp - $proof['issued'] < 600,
        ];
    }
}
