<?php

namespace App\Services\Health;

use Illuminate\Cache\RedisStore;
use Illuminate\Redis\RedisManager;

class BoundedHealthCache
{
    private RedisManager $redis;

    private RedisStore $store;

    public function __construct()
    {
        $settings = config('database.redis');
        $settings['options']['persistent'] = false;
        foreach (['default', 'cache'] as $name) {
            $settings[$name] = array_replace($settings[$name], [
                'timeout' => 1, 'read_timeout' => 1, 'max_retries' => 0, 'retry_interval' => 0, 'persistent' => false,
            ]);
        }
        $this->redis = new RedisManager(app(), $settings['client'], $settings);
        $this->store = new RedisStore($this->redis, config('cache.prefix'), config('cache.stores.redis.connection', 'cache'));
    }

    public function ping(): bool
    {
        $reply = $this->redis->connection('default')->ping();

        return $reply === true || (is_string($reply) || $reply instanceof \Stringable)
            && in_array(strtoupper((string) $reply), ['PONG', '+PONG'], true);
    }

    public function get(string $key): mixed
    {
        return $this->store->get($key);
    }

    public function put(string $key, array $value, int $seconds): void
    {
        $this->store->put($key, $value, $seconds);
    }

    /** @return array{pending_jobs: int, delayed_jobs: int, reserved_jobs: int} */
    public function mailQueueCounts(): array
    {
        $queue = 'queues:'.ServiceHealthProbes::MAIL_QUEUE;
        $connection = $this->redis->connection(config('queue.connections.redis.connection'));
        [$pending, $delayed, $reserved] = $connection->pipeline(function ($pipeline) use ($queue): void {
            $pipeline->llen($queue);
            $pipeline->zcard($queue.':delayed');
            $pipeline->zcard($queue.':reserved');
        });

        return ['pending_jobs' => (int) $pending, 'delayed_jobs' => (int) $delayed, 'reserved_jobs' => (int) $reserved];
    }
}
