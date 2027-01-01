<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Support\Str;
use SensitiveParameter;

final class AccountSettingsAccess
{
    private const int LIFETIME_SECONDS = 900;

    private const int DEVICE_PROOF_SECONDS = 7200;

    public function __construct(
        private AccountSettingsTickets $tickets,
        private ProviderCredentialAttachments $credentials,
        private EmailAddressRegistry $emails,
    ) {}

    public function allows(OAuthClient $client): bool
    {
        return $client->IsActive && in_array($client->getKey(), config('authentication-providers.account_settings.client_ids', []), true);
    }

    /** @return array{access_token: string, expires_in: int} */
    public function issue(
        string $account, OAuthClient $client, string $passwordAttachment, string $passwordRevision, ?int $sessionExpiresAt = null,
    ): array {
        return $this->issueTicket(AccountSettingsTickets::ACCESS, self::LIFETIME_SECONDS, $account, $client, $passwordAttachment, $passwordRevision, $sessionExpiresAt);
    }

    public function issueDeviceProof(string $account, OAuthClient $client, string $passwordAttachment, string $passwordRevision): array
    {
        return $this->issueTicket(AccountSettingsTickets::DEVICE_APPROVAL, self::DEVICE_PROOF_SECONDS, $account, $client, $passwordAttachment, $passwordRevision);
    }

    private function issueTicket(
        string $type, int $lifetime, string $account, OAuthClient $client, string $passwordAttachment, string $passwordRevision, ?int $sessionExpiresAt = null,
    ): array {
        $now = now()->timestamp;
        if ($sessionExpiresAt !== null) {
            abort_if($sessionExpiresAt <= $now, 401, 'A current portal session is required.');
            $lifetime = min($lifetime, $sessionExpiresAt - $now);
        }
        $token = $this->tickets->newToken();
        $this->tickets->store($type, $account, $token, $now + $lifetime, [
            'client' => $client->getKey(),
            'password_attachment' => $passwordAttachment,
            'password_revision' => $passwordRevision,
        ]);

        return ['access_token' => $token, 'expires_in' => $lifetime];
    }

    /** @return array{account: Account, client: string, digest: string, expires: int, credentialRevision: string} */
    public function resolve(#[SensitiveParameter] ?string $bearer, bool $allowDeviceProof = false): array
    {
        $ticket = $bearer === null ? null : $this->tickets->read(AccountSettingsTickets::ACCESS, $bearer);
        if ($ticket === null && $allowDeviceProof && $bearer !== null) {
            $ticket = $this->tickets->read(AccountSettingsTickets::DEVICE_APPROVAL, $bearer);
        }
        $state = $ticket === null ? null : $this->tickets->state($ticket);
        $clientId = $state['client'] ?? null;
        $client = is_string($clientId) && Str::isUuid($clientId) ? OAuthClient::query()->find($clientId) : null;
        abort_unless($client !== null && $this->allows($client) && $ticket !== null, 401, 'A current account settings session is required.');

        $account = Account::query()->whereNull('ClosedAt')->whereHas('authenticatable', fn ($identity) => $identity->where('AuthenticatableType', 'Account'))
            ->find($ticket->AttachedOnIdentifier);
        abort_unless($account !== null && ! BannedAuthenticatable::blocksGlobalAccess($account->getKey())
            && $this->emails->primaryVerified($account->getKey()) !== null
            && $this->currentCredential($account, $state), 401, 'A current account settings session is required.');

        return ['account' => $account, 'client' => $clientId, 'digest' => $ticket->AuthenticationChallengeHash,
            'expires' => $ticket->ExpiresAt->timestamp, 'credentialRevision' => $state['password_revision']];
    }

    private function currentCredential(Account $account, array $state): bool
    {
        $attachmentId = $state['password_attachment'] ?? null;
        $revision = $state['password_revision'] ?? null;
        if (! is_string($attachmentId) || ! Str::isUlid($attachmentId) || ! is_string($revision)) {
            return false;
        }

        $attachment = $account->attachedAuthenticationProviders()->where('ProviderState', 'Verified')
            ->whereHas('authenticationProvider', fn ($provider) => $provider->where('ProviderFriendlyIdentifier', ProviderVerificationClient::PASSWORD))
            ->find($attachmentId);

        return $attachment instanceof AttachedAuthenticationProvider && ($this->credentials->read($attachment)['revision'] ?? null) === $revision;
    }
}
