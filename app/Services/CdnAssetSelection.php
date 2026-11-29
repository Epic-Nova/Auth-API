<?php

namespace App\Services;

final readonly class CdnAssetSelection
{
    public const array FIELDS = ['reference', 'version', 'environment', 'deployment', 'sha256'];

    public const string UUID = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}';

    private const string VERSION = '~\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?(?:\+[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?\z~';

    private function __construct(
        public string $reference,
        public string $version,
        public string $environment,
        public string $deployment,
        public string $sha256,
        public string $visibility,
        public ?string $account,
        public ?string $profile,
        public ?string $application,
    ) {}

    public static function from(array $input): ?self
    {
        if (count($input) !== count(self::FIELDS) || array_diff(self::FIELDS, array_keys($input)) !== []
            || ! array_all($input, static fn (mixed $value): bool => is_string($value))
            || strlen($input['version']) > 64 || preg_match(self::VERSION, $input['version']) !== 1
            || ! in_array($input['environment'], ['production', 'staging', 'development'], true)
            || ! in_array($input['deployment'], ['release', 'beta', 'alpha', 'testing'], true)
            || preg_match('~\A[0-9a-f]{64}\z~', $input['sha256']) !== 1) {
            return null;
        }

        $namespace = self::parseReference($input['reference']);
        if ($namespace === null) {
            return null;
        }

        return new self($input['reference'], $input['version'], $input['environment'], $input['deployment'], $input['sha256'], ...$namespace);
    }

    public function digest(): string
    {
        return hash('sha256', implode("\n", [$this->reference, $this->version, $this->environment, $this->deployment, $this->sha256]));
    }

    public function hasOwnerNamespace(): bool
    {
        return $this->account !== null || $this->application !== null;
    }

    /** @return array{string, ?string, ?string, ?string}|null */
    private static function parseReference(string $reference): ?array
    {
        if (strlen($reference) > 512) {
            return null;
        }

        $uuid = self::UUID;
        $path = '(?<path>[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(?:/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)*)';
        $application = "(?::Application/(?<application>$uuid)/)?";
        $profilePattern = "~\Acdn:Account/(?<account>$uuid)/:(?<visibility>Protected|Private):Profile/(?<profile>[0-7][0-9A-HJKMNP-TV-Z]{25})/$application$path\z~";
        $accountPattern = "~\Acdn:(?<visibility>Protected|Private):Account/(?<account>$uuid)/$application$path\z~";
        $applicationPattern = "~\Acdn:(?<visibility>Protected|Private):Application/(?<application>$uuid)/$path\z~";
        $protectedPattern = "~\Acdn:(?<visibility>Protected)/$path\z~";

        foreach ([$profilePattern, $accountPattern, $applicationPattern, $protectedPattern] as $pattern) {
            if (preg_match($pattern, $reference, $parts, PREG_UNMATCHED_AS_NULL) === 1 && strlen($parts['path']) <= 240) {
                return [$parts['visibility'], $parts['account'] ?? null, $parts['profile'] ?? null, $parts['application'] ?? null];
            }
        }

        return null;
    }
}
