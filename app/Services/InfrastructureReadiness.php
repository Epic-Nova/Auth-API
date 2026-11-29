<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use RuntimeException;
use Throwable;

class InfrastructureReadiness
{
    public function handle(): void
    {
        try {
            $auth = DB::connection('AuthConnection')->getSchemaBuilder();
            $restrictions = DB::connection('RestrictionsConnection')->getSchemaBuilder();
            $redis = Redis::ping();
            $workloadVerifierToken = config('infrastructure.workload_verifier_token_file');

            if (! $auth->hasColumn('IssuedTokens', 'WorkloadInstanceIdentifier')
                || ! $restrictions->hasColumn('Shards', 'InfrastructureBootstrap')
                || ($redis !== true && strtoupper((string) $redis) !== 'PONG')
                || ! app()->bound(ServerInstanceAuthority::class)
                || ! is_readable((string) config('infrastructure.keyforge_authority_token_file'))
                || ($workloadVerifierToken && ! is_readable($workloadVerifierToken))) {
                throw new RuntimeException;
            }

            $jwk = config('auth.jwk');
            foreach (['kid', 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'] as $component) {
                if (! is_string($jwk[$component] ?? null) || $jwk[$component] === '') {
                    throw new RuntimeException;
                }
            }
        } catch (Throwable) {
            throw new RuntimeException('Auth API infrastructure is not ready.');
        }
    }
}
