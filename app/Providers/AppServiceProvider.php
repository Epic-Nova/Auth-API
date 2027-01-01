<?php

namespace App\Providers;

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Models\Authentication\Server;
use App\Services\Authentication\DeploymentPolicy;
use App\Services\Health\AuthMailWorkerHeartbeat;
use App\Services\InfrastructureReadiness;
use App\Services\KeyForgeInstanceAuthority;
use App\Services\ServerInstanceAuthority;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Foundation\Events\DiagnosingHealth;
use Illuminate\Http\Request;
use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Events\Looping;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        $url = (string) config('infrastructure.keyforge_authority_url');
        $tokenFile = (string) config('infrastructure.keyforge_authority_token_file');

        if ($url !== '' && $tokenFile !== '') {
            $this->app->singleton(ServerInstanceAuthority::class, fn () => new KeyForgeInstanceAuthority(
                $url,
                $tokenFile,
                (bool) config('infrastructure.keyforge_authority_allow_internal_http'),
            ));
        }
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        RateLimiter::for('deployment-verifier', static function (Request $request): Limit {
            if (! DeploymentPolicy::trustedGateway($request)) {
                return Limit::perMinute(60)->by('unknown:'.$request->route()->uri().':'.$request->ip());
            }

            return Limit::perMinute(max(1, (int) config('infrastructure.gateway_verifications_per_minute')))
                ->by($request->route()->uri().':'.$request->ip());
        });

        if (config('infrastructure.readiness_enabled')) {
            Event::listen(DiagnosingHealth::class, InfrastructureReadiness::class);
        }
        if (app()->runningInConsole()) {
            Event::listen([Looping::class, JobProcessing::class, JobProcessed::class, JobExceptionOccurred::class],
                [AuthMailWorkerHeartbeat::class, 'record']);
        }

        Relation::enforceMorphMap([
            'Authenticatable' => Authenticatable::class,
            'Account' => Account::class,
            'Profile' => Profile::class,
            'AuthenticationProvider' => AuthenticationProvider::class,
            'Server' => Server::class,
            'OAuthClient' => OAuthClient::class,
        ]);
    }
}
