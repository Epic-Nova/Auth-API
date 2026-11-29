<?php

namespace App\Console\Commands;

use App\Services\Authentication\HostedProviderWorkloadAccess;
use DomainException;
use Illuminate\Console\Command;
use Throwable;

final class ManageHostedProviderWorkloadCommand extends Command
{
    private const array ACTION_OPTIONS = [
        'register' => ['shard', 'application'],
        'approve-launch' => ['instance', 'package-version', 'package-sha256'],
        'lease' => ['jti', 'instance', 'key-id', 'package-version', 'package-sha256'],
        'revoke-lease' => ['jti'],
        'revoke' => [],
    ];

    protected $signature = 'nova:hosted-provider-workload
        {action : register, approve-launch, lease, revoke-lease or revoke}
        {provider : Exact approved authentication provider ID}
        {--shard= : Existing active Shard bound to the provider Application}
        {--application= : Existing dedicated provider Application UUID}
        {--jti= : Exact workload token JTI}
        {--instance= : Exact provider deployment instance ID}
        {--key-id= : KeyForge recipient key ID from verified deployment evidence}
        {--package-version= : Exact approved provider package version}
        {--package-sha256= : Exact approved provider package SHA-256}';

    protected $description = 'Register a hosted provider Application or manage its attested workload leases';

    protected $help = <<<'HELP'
        register requires --shard and --application. The Shard must already bind the dedicated Application. Registration assigns only its provider-specific credential scope.

        approve-launch requires --instance, --package-version and --package-sha256. Approve the new instance before server login. The provider can use the approval for five minutes with its matching workload token.

        lease requires --jti, --instance, --key-id, --package-version and --package-sha256. Use trusted deployment evidence that links the exact running instance to the approved package.

        revoke-lease requires --jti. revoke removes the provider registration and its leases.
        HELP;

    public function handle(HostedProviderWorkloadAccess $workloads): int
    {
        $action = (string) $this->argument('action');
        $required = self::ACTION_OPTIONS[$action] ?? null;
        if ($required === null) {
            $this->error('Choose register, approve-launch, lease, revoke-lease or revoke.');

            return self::INVALID;
        }

        $knownOptions = array_merge(...array_values(self::ACTION_OPTIONS));
        $unexpected = array_map(static fn (string $name): string => '--'.$name, array_diff($knownOptions, $required));
        $arguments = array_map($this->option(...), $required);
        if ($this->input->hasParameterOption($unexpected, true)
            || ! array_all($arguments, static fn (mixed $value): bool => is_string($value) && $value !== '')) {
            $description = $required === [] ? 'no options' : '--'.implode(', --', $required);
            $this->error("The {$action} action requires {$description}.");

            return self::INVALID;
        }

        $provider = (string) $this->argument('provider');

        try {
            match ($action) {
                'register' => $workloads->register($provider, ...$arguments),
                'approve-launch' => $workloads->approveLaunch($provider, ...$arguments),
                'lease' => $workloads->lease($provider, ...$arguments),
                'revoke-lease' => $workloads->revokeLease($provider, ...$arguments),
                'revoke' => $workloads->revoke($provider),
            };
        } catch (DomainException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (Throwable) {
            $this->error('The hosted provider workload operation could not be completed.');

            return self::FAILURE;
        }

        $this->info('Hosted provider workload operation completed.');

        return self::SUCCESS;
    }
}
