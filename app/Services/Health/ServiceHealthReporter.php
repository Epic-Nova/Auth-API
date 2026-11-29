<?php

namespace App\Services\Health;

use Throwable;

class ServiceHealthReporter
{
    public const COMPONENTS = ['runtime', 'supervisor', 'auth_database', 'restrictions_database', 'application_database', 'redis', 'signing', 'password_provider', 'mail_transport', 'mail_queue', 'mail_worker'];

    public function __construct(private ServiceHealthProbes $probes) {}

    public function collect(): array
    {
        $started = $this->monotonicNanoseconds();
        $components = [];
        $probeOrder = array_merge(array_diff(self::COMPONENTS, ['mail_transport']), ['mail_transport']);
        foreach ($probeOrder as $key) {
            $probeStarted = $this->monotonicNanoseconds();
            $remaining = config('service-health.budget_ms', 6000) - ($probeStarted - $started) / 1000000;
            $reserve = match ($key) {
                'mail_transport' => 3300,
                'supervisor', 'signing' => 250,
                default => 2100,
            };
            if ($remaining < $reserve) {
                $components[$key] = ['status' => 'unknown', 'measured_at' => null, 'duration_ms' => null, 'measurements' => []];

                continue;
            }
            try {
                $component = $this->probes->probe($key, (int) $remaining);
            } catch (Throwable) {
                $component = ['status' => 'unhealthy', 'measurements' => []];
            }
            $components[$key] = $component + ['measured_at' => now()->utc()->toIso8601String(),
                'duration_ms' => $component['status'] === 'unknown' ? null : (int) round(($this->monotonicNanoseconds() - $probeStarted) / 1000000)];
        }
        $components = array_replace(array_fill_keys(self::COMPONENTS, []), $components);
        $statuses = array_column($components, 'status');
        $critical = ['runtime', 'auth_database', 'restrictions_database', 'application_database', 'redis', 'signing', 'password_provider'];
        $criticalFailure = collect($critical)->contains(fn (string $key) => $components[$key]['status'] === 'unhealthy');
        $status = $criticalFailure ? 'unhealthy'
            : (count(array_unique($statuses)) === 1 && $statuses[0] === 'unknown' ? 'unknown'
                : (in_array('unhealthy', $statuses, true) || in_array('degraded', $statuses, true) || in_array('unknown', $statuses, true) ? 'degraded' : 'healthy'));

        return ['service' => 'auth-api', 'status' => $status, 'measured_at' => now()->utc()->toIso8601String(),
            'duration_ms' => (int) round(($this->monotonicNanoseconds() - $started) / 1000000), 'components' => $components];
    }

    protected function monotonicNanoseconds(): int
    {
        return hrtime(true);
    }
}
