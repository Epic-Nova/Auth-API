<?php

namespace App\Console\Commands;

use App\Services\CdnAssetSelection;
use App\Services\CdnContentAccess;
use Illuminate\Console\Command;
use JsonException;
use stdClass;

final class SetCdnReadPolicyCommand extends Command
{
    protected $signature = 'nova:set-cdn-read-policy {policy-file : Path to a JSON asset policy} {--revoke : Remove the policy for this exact asset}';

    protected $description = 'Set the Auth read policy for one CDN asset version and digest';

    public function handle(CdnContentAccess $access): int
    {
        $path = (string) $this->argument('policy-file');
        $json = is_file($path) ? @file_get_contents($path, length: 8193) : false;
        if ($json === false || strlen($json) > 8192) {
            $this->error('Provide a readable CDN policy file up to 8 KiB.');

            return self::INVALID;
        }

        try {
            $document = json_decode($json, depth: 5, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $document = null;
        }

        if (! $document instanceof stdClass) {
            $this->error('The CDN policy must be a JSON object.');

            return self::INVALID;
        }

        $data = get_object_vars($document);
        $policyFields = ['grant_accounts' => [], 'allow_authenticated' => false];
        $asset = CdnAssetSelection::from(array_diff_key($data, $policyFields));
        $policy = $data + $policyFields;
        if ($asset === null || ! CdnContentAccess::validGrants($policy['grant_accounts'])
            || ! is_bool($policy['allow_authenticated'])) {
            $this->error('Provide an exact Protected or Private asset and valid Account grants.');

            return self::INVALID;
        }

        if ($this->option('revoke')) {
            $access->revoke($asset);
            $this->info('CDN read policy revoked.');

            return self::SUCCESS;
        }

        if (! $access->publish($asset, $policy['grant_accounts'], $policy['allow_authenticated'])) {
            $this->error('The namespace owner is inactive or the access mode does not match the asset visibility.');

            return self::FAILURE;
        }

        $this->info('CDN read policy saved.');

        return self::SUCCESS;
    }
}
