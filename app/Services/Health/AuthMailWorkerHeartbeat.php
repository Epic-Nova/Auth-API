<?php

namespace App\Services\Health;

use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Events\Looping;
use Throwable;

final class AuthMailWorkerHeartbeat
{
    public function __construct(private BoundedHealthCache $cache) {}

    public function record(Looping|JobProcessing|JobProcessed|JobExceptionOccurred $event): void
    {
        $queues = $event instanceof Looping ? explode(',', $event->queue) : [$event->job->getQueue()];
        if (! config('authentication-providers.password_recovery.enabled') || $event->connectionName !== config('queue.default')
            || ! in_array(ServiceHealthProbes::MAIL_QUEUE, $queues, true)) {
            return;
        }
        try {
            $this->cache->put(ServiceHealthProbes::WORKER_KEY, ['observed_at' => time()], 60);
        } catch (Throwable) {
            // A monitoring write must not interrupt the mail worker.
        }
    }
}
