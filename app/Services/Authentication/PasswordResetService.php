<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Mail\Message;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Throwable;

final class PasswordResetService
{
    public function __construct(
        private readonly EmailAddressRegistry $emailRegistry,
        private readonly ProviderVerificationClient $provider,
        private readonly ProviderCredentialAttachments $credentials,
    ) {}

    public static function isSandboxDev(): bool
    {
        return app()->environment(['local', 'development']) && config('infrastructure.dev_sandbox') === 'development';
    }

    public function enabled(): bool
    {
        return config('authentication-providers.password_recovery.enabled') === true;
    }

    public function callback(string $client): ?string
    {
        $file = config('authentication-providers.password_recovery.callbacks_file');
        $contents = is_string($file) && is_file($file) ? @file_get_contents($file, length: 16385) : false;
        if ($contents === false || strlen($contents) > 16384) {
            return null;
        }

        $callbacks = json_decode($contents, true, 4);
        $url = is_array($callbacks) ? ($callbacks[$client] ?? null) : null;
        if (! is_string($url) || strlen($url) > 2048 || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return null;
        }

        $parts = parse_url($url);
        $path = $parts['path'] ?? '';
        if (! is_string($path) || $path === '' || str_starts_with($path, '//')
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        return ($parts['scheme'] ?? null) === 'https'
            || (self::isSandboxDev() && ($parts['scheme'] ?? null) === 'http' && ($parts['host'] ?? null) === '127.0.0.1')
            ? $url : null;
    }

    public function deliver(string $key, string $client): void
    {
        $callback = $this->enabled() ? $this->callback($client) : null;
        if ($callback === null || ! OAuthClient::query()->whereKey($client)->where('IsActive', true)->exists() || ! $this->safeMailConfiguration()) {
            return;
        }

        $identity = $this->emailRegistry->verifiedByKey($key);
        if ($identity === null) {
            return;
        }

        try {
            $issued = $this->provider->issuePasswordRecovery();
        } catch (ProviderVerificationUnavailable) {
            Log::warning('Nova ID provider could not issue a password recovery challenge.');

            return;
        }
        $digest = $issued['token_digest'];
        $lifetime = $issued['expires_in'];
        $destination = DB::connection('AuthConnection')->transaction(function () use ($identity, $key, $client, $digest, $lifetime): ?string {
            $account = $identity['account'];
            if (! $this->lockActiveAccount($account) || $this->emailRegistry->verifiedByKey($key) !== $identity) {
                return null;
            }

            $attachment = $this->passwordAttachment($account);
            $credential = $attachment === null ? null : $this->credentials->read($attachment);
            if ($credential === null) {
                return null;
            }

            $this->tokens()->upsert([[
                'AccountIdentifier' => $account,
                'TokenDigest' => $digest,
                'ClientIdentifier' => $client,
                'EmailIdentityIdentifier' => $identity['identity'],
                'EmailIdentityKey' => $key,
                'PasswordAttachmentIdentifier' => $attachment->getKey(),
                'CredentialFingerprint' => hash('sha256', $credential['revision']),
                'ExpiresAt' => now()->addSeconds($lifetime)->timestamp,
            ]], ['AccountIdentifier'], [
                'TokenDigest', 'ClientIdentifier', 'EmailIdentityIdentifier', 'EmailIdentityKey',
                'PasswordAttachmentIdentifier', 'CredentialFingerprint', 'ExpiresAt',
            ]);

            return $identity['address'];
        }, 3);
        if ($destination === null) {
            return;
        }

        $link = $callback.'#nova-password-reset='.$issued['token'];
        try {
            Mail::mailer('smtp')->raw(
                "A password reset was requested for your Nova ID account.\n\n".$link.
                "\n\nThis link expires in 15 minutes. You can ignore this message if you did not request it.\n",
                static fn (Message $mail) => $mail->to($destination)->subject('Reset your Nova ID password'),
            );
        } catch (Throwable) {
            $this->tokens()->where('TokenDigest', $digest)->delete();
            Log::warning('Nova ID password recovery mail could not be sent.');
        }
    }

    public function complete(string $client, #[\SensitiveParameter] string $token, #[\SensitiveParameter] string $password): bool
    {
        $digest = $this->provider->passwordRecoveryDigest($token);
        $candidate = $this->tokens()->where('TokenDigest', $digest)->first();
        if ($candidate === null || $candidate->ClientIdentifier !== $client || (int) $candidate->ExpiresAt <= now()->timestamp) {
            return false;
        }

        $replacement = $this->provider->preparePasswordRecovery($token, $candidate->TokenDigest, $password);
        if ($replacement === null) {
            return false;
        }

        return DB::connection('AuthConnection')->transaction(function () use ($candidate, $client, $digest, $replacement): bool {
            $account = $candidate->AccountIdentifier;
            if (! $this->lockActiveAccount($account)) {
                return false;
            }

            $reset = $this->tokens()->where('TokenDigest', $digest)->lockForUpdate()->first();
            if ($reset === null || $reset->AccountIdentifier !== $account || $reset->ClientIdentifier !== $client
                || (int) $reset->ExpiresAt <= now()->timestamp) {
                return false;
            }

            $email = $this->emailRegistry->verifiedByKey($reset->EmailIdentityKey);
            $attachment = $this->passwordAttachment($account, $reset->PasswordAttachmentIdentifier);
            $credential = $attachment === null ? null : $this->credentials->read($attachment);
            if ($email === null || $email['identity'] !== $reset->EmailIdentityIdentifier || $email['account'] !== $account
                || $attachment === null || $credential === null
                || ! hash_equals($reset->CredentialFingerprint, hash('sha256', $credential['revision']))
                || ! $this->credentials->replace($attachment, $credential['revision'], $replacement)) {
                return false;
            }

            IssuedToken::query()->where('IssuedToAuthenticatable', $account)->where('TokenState', 'Active')
                ->where('TokenType', 'Access')->update(['TokenState' => 'Revoked']);
            $this->tokens()->where('AccountIdentifier', $account)->where('TokenDigest', $digest)->delete();

            return true;
        }, 3);
    }

    private function safeMailConfiguration(): bool
    {
        if (config('mail.mailers.smtp.transport') !== 'smtp') {
            return false;
        }

        return ! self::isSandboxDev() || (config('mail.mailers.smtp.host') === 'mailpit'
            && (int) config('mail.mailers.smtp.port') === 1025 && ! config('mail.mailers.smtp.url'));
    }

    private function lockActiveAccount(string $account): bool
    {
        return Account::query()->whereKey($account)->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn (Builder $identity) => $identity->where('AuthenticatableType', 'Account'))
            ->lockForUpdate()->first()?->getKey() === $account;
    }

    private function passwordAttachment(string $account, ?string $attachmentId = null): ?AttachedAuthenticationProvider
    {
        return AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)
            ->where('ProviderState', 'Verified')
            ->whereHas('authenticationProvider', fn (Builder $provider) => $provider->where('ProviderFriendlyIdentifier', ProviderVerificationClient::PASSWORD)
                ->where('bCanUserLoginWithProvider', true))
            ->when($attachmentId !== null, fn (Builder $query) => $query->whereKey($attachmentId))
            ->orderByDesc('bIsPrimary')->orderBy('AttachedAuthenticationProviderIdentifier')->lockForUpdate()->first();
    }

    private function tokens(): QueryBuilder
    {
        return DB::connection('AuthConnection')->table('PasswordResetTokens');
    }
}
