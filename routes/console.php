<?php

use App\Console\Commands\PruneAuthenticationChallengesCommand;
use App\Models\Authentication\NativeDeviceGrant;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Schedule::command(PruneAuthenticationChallengesCommand::class)->everyMinute()->withoutOverlapping(2);
Schedule::call(fn () => NativeDeviceGrant::query()->where('ExpiresAt', '<=', now())->delete())
    ->name('prune-native-device-grants')->everyFiveMinutes()->withoutOverlapping(2);

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');
