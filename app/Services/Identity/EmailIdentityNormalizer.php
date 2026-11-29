<?php

namespace App\Services\Identity;

use InvalidArgumentException;
use Normalizer;

class EmailIdentityNormalizer
{
    public function normalize(string $email): NormalizedEmailIdentity
    {
        $originalAddress = $email;
        $workingAddress = preg_replace('/^\s+|\s+$/u', '', $email);

        if (! is_string($workingAddress) || $workingAddress === '' || preg_match('/\s/u', $workingAddress) === 1) {
            throw new InvalidArgumentException('The email address cannot be normalized.');
        }

        $separatorPosition = strrpos($workingAddress, '@');

        if ($separatorPosition === false || $separatorPosition === 0) {
            throw new InvalidArgumentException('The email address cannot be normalized.');
        }

        $localPart = substr($workingAddress, 0, $separatorPosition);
        $normalizedDomain = $this->normalizeDomain(substr($workingAddress, $separatorPosition + 1));

        if ($normalizedDomain === null) {
            throw new InvalidArgumentException('The email address cannot be normalized.');
        }

        $normalizedLocalPart = Normalizer::normalize($localPart, Normalizer::FORM_C);

        if (! is_string($normalizedLocalPart) || $normalizedLocalPart === '') {
            throw new InvalidArgumentException('The email address cannot be normalized.');
        }

        $providerRules = $this->providerRulesFor($normalizedDomain);

        if (($providerRules['strip_plus_tag'] ?? false) && $this->isSimpleLocalPart($normalizedLocalPart)) {
            $plusPosition = strpos($normalizedLocalPart, '+');

            if ($plusPosition !== false && $plusPosition > 0) {
                $normalizedLocalPart = substr($normalizedLocalPart, 0, $plusPosition);
            }
        }

        if ($providerRules['strip_dots'] ?? false) {
            $normalizedLocalPart = str_replace('.', '', $normalizedLocalPart);
        }

        if ($providerRules['lowercase_local_part'] ?? false) {
            $normalizedLocalPart = mb_strtolower($normalizedLocalPart, 'UTF-8');
        }

        $canonicalDomain = $normalizedDomain;

        if (is_string($providerRules['canonical_domain'] ?? null)) {
            $canonicalDomain = $this->normalizeDomain($providerRules['canonical_domain']) ?? $normalizedDomain;
        }

        $canonicalAddress = $normalizedLocalPart.'@'.$canonicalDomain;
        $algorithm = (string) config('email-identity.identity_key_algorithm', 'sha256');

        return new NormalizedEmailIdentity(
            originalAddress: $originalAddress,
            deliveryAddress: $originalAddress,
            normalizedDomain: $normalizedDomain,
            canonicalAddress: $canonicalAddress,
            canonicalIdentityKey: hash($algorithm, $canonicalAddress),
        );
    }

    public function normalizeDomain(string $domain): ?string
    {
        $domain = preg_replace('/^\s+|\s+$/u', '', $domain);

        if (! is_string($domain) || $domain === '' || preg_match('/\s/u', $domain) === 1) {
            return null;
        }

        $domain = rtrim($domain, '.');
        $asciiDomain = idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46, $idnaInfo);

        if ($asciiDomain === false || ($idnaInfo['errors'] ?? 0) !== 0) {
            return null;
        }

        $asciiDomain = strtolower($asciiDomain);

        if (strlen($asciiDomain) > 253) {
            return null;
        }

        foreach (explode('.', $asciiDomain) as $label) {
            if ($label === '' || strlen($label) > 63 || preg_match('/^(?!-)[a-z0-9-]+(?<!-)$/', $label) !== 1) {
                return null;
            }
        }

        return $asciiDomain;
    }

    /** @return array{strip_plus_tag?: bool, lowercase_local_part?: bool, strip_dots?: bool, canonical_domain?: string|null} */
    private function providerRulesFor(string $normalizedDomain): array
    {
        foreach ((array) config('email-identity.providers', []) as $domain => $rules) {
            if ($this->normalizeDomain((string) $domain) === $normalizedDomain && is_array($rules)) {
                return $rules;
            }
        }

        return [];
    }

    private function isSimpleLocalPart(string $localPart): bool
    {
        return preg_match("/^[a-z0-9.!#$%&'*+\\/=?^_`{|}~-]+$/iu", $localPart) === 1;
    }
}
