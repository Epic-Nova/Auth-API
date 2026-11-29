<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;

final class MeshPrimaryElection
{
    private const string CACHE_KEY = 'celestia:mesh:v2:primary-election';

    private const int TERM_SECONDS = 90;

    /**
     * Submit a vote while holding the mesh registry lock. The configured roster
     * is the quorum denominator, including absent or partitioned nodes.
     */
    public function vote(array $instance, array $active): ?array
    {
        $roster = $this->roster();
        if ($roster === []) {
            return null;
        }

        $eligible = $this->eligible($roster, $active);
        $term = $this->term();
        $key = $this->key($roster);
        $state = Cache::get($key);
        if (is_array($state) && $state['term'] > $term) {
            return null;
        }

        if (! is_array($state) || $state['term'] !== $term) {
            $state = ['term' => $term, 'candidate' => null, 'votes' => []];
        }

        if ($state['candidate'] === null && $eligible !== []) {
            uasort($eligible, static fn (array $left, array $right): int =>
                ($right['operator_priority'] ?? 0) <=> ($left['operator_priority'] ?? 0)
                ?: ($right['uptime_seconds'] ?? 0) <=> ($left['uptime_seconds'] ?? 0)
                ?: strcmp($left['instance_id'], $right['instance_id']));
            $state['candidate'] = array_key_first($eligible);
        }

        $voter = $instance['instance_id'];
        $candidate = $state['candidate'];
        if ($candidate !== null && isset($eligible[$voter], $eligible[$candidate])
            && ($instance['vote_term'] ?? null) === $term && ($instance['vote_candidate'] ?? null) === $candidate) {
            $state['votes'][$voter] = $eligible[$voter]['expires_at'];
        }

        if (! Cache::put($key, $state, self::TERM_SECONDS * 2)) {
            return null;
        }

        return $this->view($roster, $state, $eligible);
    }

    public function snapshot(array $active): ?array
    {
        $roster = $this->roster();
        if ($roster === []) {
            return null;
        }

        $state = Cache::get($this->key($roster));
        if (! is_array($state) || $state['term'] !== $this->term()) {
            return null;
        }

        return $this->view($roster, $state, $this->eligible($roster, $active));
    }

    private function view(array $roster, array $state, array $eligible): array
    {
        $candidate = $state['candidate'];
        $quorum = max(intdiv(count($roster), 2) + 1, (int) config('celestia.mesh.election.minimum_quorum'));
        $now = now()->timestamp;
        $votes = array_filter($state['votes'], static fn (int $expiry): bool => $expiry > $now);
        $voters = array_intersect_key($eligible, $votes);
        $hasPrimary = $candidate !== null && isset($eligible[$candidate], $voters[$candidate]) && count($voters) >= $quorum;

        return [
            'term' => $state['term'],
            'candidate' => $candidate,
            'primary' => $hasPrimary ? $candidate : null,
            'quorum' => $quorum,
            'votes' => count($voters),
            'expires_at' => $hasPrimary ? min(
                ($state['term'] + 1) * self::TERM_SECONDS,
                ...array_values(array_intersect_key($votes, $voters)),
                ...array_column($voters, 'expires_at'),
            ) : null,
        ];
    }

    private function eligible(array $roster, array $active): array
    {
        $eligible = [];
        foreach ($active as $instance) {
            if (in_array($instance['instance_id'], $roster, true) && $instance['health'] === 'healthy'
                && in_array('mesh.primary', $instance['capabilities'] ?? [], true)) {
                $expiry = strtotime($instance['expires_at']);
                if ($expiry !== false && $expiry > now()->timestamp) {
                    $eligible[$instance['instance_id']] = [...$instance, 'expires_at' => $expiry];
                }
            }
        }

        return $eligible;
    }

    private function roster(): array
    {
        $ids = config('celestia.mesh.election_nodes');
        if (! is_array($ids) || count($ids) > 16) {
            return [];
        }

        foreach ($ids as $id) {
            if (! is_string($id) || preg_match('/\A[A-Za-z][A-Za-z0-9._:-]{0,127}\z/', $id) !== 1) {
                return [];
            }
        }

        $ids = array_values(array_unique($ids));
        sort($ids, SORT_STRING);

        return $ids;
    }

    private function key(array $roster): string
    {
        return self::CACHE_KEY.':'.hash('sha256', json_encode($roster, JSON_THROW_ON_ERROR));
    }

    private function term(): int
    {
        return intdiv(now()->timestamp, self::TERM_SECONDS);
    }
}
