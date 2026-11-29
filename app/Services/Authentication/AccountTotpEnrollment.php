<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\AuthenticationProvider;
use Closure;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;

final class AccountTotpEnrollment
{
    private const int MAX_ATTEMPTS = 5;

    public function __construct(
        private AccountSettingsTickets $tickets,
        private ProviderCredentialAttachments $credentials,
        private ProviderVerificationClient $verifier,
        private LoginFactorPolicy $factors,
    ) {}

    public function list(Account $account): array
    {
        $contracts = config('authentication-providers.providers', []);
        $available = AuthenticationProvider::query()->where('ProviderState', 'PublicAvailable')
            ->where('bCanUserLoginWithProvider', true)->whereIn('ProviderFriendlyIdentifier', array_keys($contracts))
            ->orderBy('ProviderFriendlyIdentifier')->get();
        $attachments = $account->attachedAuthenticationProviders()->whereIn('AuthenticationProviderIdentifier', $available->modelKeys())
            ->get()->keyBy('AuthenticationProviderIdentifier');

        return $available->map(function (AuthenticationProvider $provider) use ($attachments): array {
            $id = $provider->ProviderFriendlyIdentifier;
            $attachment = $attachments->get($provider->getKey());
            $enrolled = $attachment?->ProviderState === 'Verified';
            $actions = [];
            if ($id === ProviderVerificationClient::TOTP && $this->supportsTotp() && ($attachment === null || $enrolled)) {
                $actions = $enrolled && $attachment->bIsPrimary ? [] : $this->actions($enrolled);
            }
            $label = match ($id) {
                ProviderVerificationClient::PASSWORD => 'Password',
                ProviderVerificationClient::TOTP => 'Authenticator app',
                default => Str::headline(Str::afterLast($id, '.')),
            };
            $description = $id === ProviderVerificationClient::TOTP
                ? 'Use a code from your authenticator app when you sign in.' : trim((string) $provider->ProviderDescription);

            return [
                'id' => $id,
                'label' => $label,
                'description' => strcasecmp($description, $label) === 0 ? '' : $description,
                'enrolled' => $enrolled,
                'actions' => $actions,
            ];
        })->all();
    }

    public function start(array $session, string $providerId, #[SensitiveParameter] string $password): array
    {
        $account = $session['account'];
        $this->limit($account, 'start');

        return $this->transaction($account, function () use ($account, $session, $providerId, $password): array {
            $provider = $this->totpProvider($providerId);
            if ($this->attachment($account, $provider) !== null) {
                $this->changed();
            }

            $first = $this->passwordCredential($account);
            $this->requireCurrentGrant($session, $first['revision']);
            $decision = $this->verifier->verifyCredential(ProviderVerificationClient::PASSWORD, $first['document'], ['password' => $password]);
            if (! $decision['verified'] || $decision['replacement_document'] !== null) {
                throw ValidationException::withMessages(['fields.password' => 'Enter your current password.']);
            }

            $ticket = $this->tickets->newToken();
            $binding = $this->tickets->newToken();
            $setup = $this->verifier->beginTotpEnrollment($binding, 'Nova ID '.substr($account->getKey(), 0, 8));
            $expires = min($session['expires'], now()->timestamp + $setup['expires_in']);
            $expiresIn = $expires - now()->timestamp;
            abort_if($expiresIn <= 0, 401, 'A current account settings session is required.');

            $this->tickets->deleteEnrollments($account->getKey());
            $this->tickets->store(AccountSettingsTickets::ENROLLMENT, $account->getKey(), $ticket, $expires, [
                'client' => $session['client'],
                'grant' => $session['digest'],
                'provider' => $provider->getKey(),
                'password_revision' => $first['revision'],
                'binding' => $binding,
                'pending' => $setup['pending_document'],
                'attempts' => 0,
            ]);

            return ['ticket' => $ticket, 'expiresIn' => $expiresIn, 'qr' => $setup['qr']];
        });
    }

    public function confirm(array $session, string $providerId, #[SensitiveParameter] string $ticketId, #[SensitiveParameter] string $code): void
    {
        $account = $session['account'];
        $this->limit($account, 'confirm');

        $enrolled = $this->transaction($account, function () use ($account, $session, $providerId, $ticketId, $code): bool {
            $provider = $this->totpProvider($providerId);
            $ticket = $this->tickets->read(AccountSettingsTickets::ENROLLMENT, $ticketId, $account->getKey(), lock: true);
            $state = $ticket === null ? null : $this->tickets->state($ticket);
            if (($state['client'] ?? null) !== $session['client'] || ($state['grant'] ?? null) !== $session['digest']
                || ($state['provider'] ?? null) !== $provider->getKey() || ! is_string($state['binding'] ?? null)
                || ! is_string($state['pending'] ?? null) || ! is_int($state['attempts'] ?? null) || $state['attempts'] >= self::MAX_ATTEMPTS
                || ($state['password_revision'] ?? null) !== $this->passwordCredential($account)['revision']) {
                $this->expired();
            }
            if ($this->attachment($account, $provider) !== null) {
                $this->changed();
            }

            $document = $this->verifier->confirmTotpEnrollment($state['binding'], $state['pending'], $code);
            if ($ticket->ExpiresAt->isPast()) {
                $this->expired();
            }
            if ($document === null) {
                $state['attempts']++;
                $this->tickets->update($ticket, $state);

                return false;
            }

            $attachment = $account->attachedAuthenticationProviders()->create([
                'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
                'AuthenticationProviderIdentifier' => $provider->getKey(),
                'ProviderState' => 'Verified',
                'bIsPrimary' => false,
            ]);
            if (! $this->credentials->replace($attachment, null, $document)) {
                $this->changed();
            }
            $ticket->delete();

            return true;
        });

        if (! $enrolled) {
            throw ValidationException::withMessages(['fields.code' => 'Enter a current code from your authenticator app.']);
        }
    }

    public function disable(array $session, string $providerId, #[SensitiveParameter] string $code): void
    {
        $account = $session['account'];
        $this->limit($account, 'disable');

        $this->transaction($account, function () use ($account, $session, $providerId, $code): void {
            $provider = $this->totpProvider($providerId);
            $attachment = $this->attachment($account, $provider);
            if ($attachment === null || $attachment->ProviderState !== 'Verified' || $attachment->bIsPrimary) {
                $this->changed();
            }
            $this->requireCurrentGrant($session, $this->passwordCredential($account)['revision']);
            $credential = $this->credentials->read($attachment);
            if ($credential === null) {
                $this->changed();
            }
            $decision = $this->verifier->verifyCredential(ProviderVerificationClient::TOTP, $credential['document'], ['code' => $code]);
            if (! $decision['verified'] || $decision['replacement_document'] === null) {
                throw ValidationException::withMessages(['fields.code' => 'Enter a current code from your authenticator app.']);
            }
            if (! $this->credentials->removeEnrollment($attachment, $credential['revision'])) {
                $this->changed();
            }
        });
    }

    private function supportsTotp(): bool
    {
        return (bool) config('authentication-providers.account_settings.totp_enrollment_enabled')
            && isset(config('authentication-providers.providers', [])[ProviderVerificationClient::TOTP])
            && $this->factors->canFollow(ProviderVerificationClient::PASSWORD, ProviderVerificationClient::TOTP);
    }

    private function totpProvider(string $provider): AuthenticationProvider
    {
        abort_unless($provider === ProviderVerificationClient::TOTP && $this->supportsTotp(), 404);

        return AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $provider)
            ->where('ProviderState', 'PublicAvailable')->where('bCanUserLoginWithProvider', true)->firstOrFail();
    }

    private function attachment(Account $account, AuthenticationProvider $provider): ?AttachedAuthenticationProvider
    {
        return $account->attachedAuthenticationProviders()->where('AuthenticationProviderIdentifier', $provider->getKey())->lockForUpdate()->first();
    }

    private function passwordCredential(Account $account): array
    {
        $attachment = $account->attachedAuthenticationProviders()->where('ProviderState', 'Verified')
            ->whereHas('authenticationProvider', fn ($provider) => $provider->where('ProviderFriendlyIdentifier', ProviderVerificationClient::PASSWORD))
            ->lockForUpdate()->first();
        $credential = $attachment === null ? null : $this->credentials->read($attachment);
        if ($credential === null) {
            $this->changed();
        }

        return $credential;
    }

    private function transaction(Account $account, Closure $action): mixed
    {
        try {
            return DB::connection('AuthConnection')->transaction(function () use ($account, $action): mixed {
                Account::query()->whereNull('ClosedAt')->lockForUpdate()->findOrFail($account->getKey());

                return $action();
            });
        } catch (ProviderVerificationUnavailable) {
            $this->error(503, 'account_settings.provider_unavailable', 'The authentication provider is unavailable. Try again.');
        }
    }

    private function requireCurrentGrant(array $session, string $revision): void
    {
        abort_unless($session['expires'] > now()->timestamp && $session['credentialRevision'] === $revision, 401, 'A current account settings session is required.');
    }

    private function limit(Account $account, string $action): void
    {
        abort_unless(RateLimiter::attempt('account-settings:'.$action.':'.$account->getKey(), self::MAX_ATTEMPTS, static fn () => true, 60), 429);
    }

    private function expired(): never
    {
        $this->error(409, 'account_settings.enrollment_expired', 'This authenticator setup has expired. Start setup again.');
    }

    private function changed(): never
    {
        $this->error(409, 'account_settings.provider_state_changed', 'Your authentication settings changed. Reload and try again.');
    }

    private function error(int $status, string $code, string $message): never
    {
        throw new HttpResponseException(response()->json(['error' => ['code' => $code, 'message' => $message]], $status, ['Cache-Control' => 'no-store']));
    }

    private function actions(bool $enrolled): array
    {
        $code = ['id' => 'code', 'type' => 'one-time-code', 'label' => 'Authenticator code', 'required' => true, 'maxLength' => 6];

        return $enrolled ? [['id' => 'disable', 'fields' => [$code]]] : [
            ['id' => 'start', 'fields' => [['id' => 'password', 'type' => 'password', 'label' => 'Current password', 'required' => true, 'maxLength' => 512]]],
            ['id' => 'confirm', 'fields' => [$code, ['id' => 'consent', 'type' => 'checkbox', 'label' => 'Require an authenticator code when I sign in', 'required' => true]]],
        ];
    }
}
