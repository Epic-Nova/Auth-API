<?php

namespace App\Http\Requests\v1;

use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\PortalAccountAccess;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

final class OwnerReservationRequest extends FormRequest
{
    public function authorize(PortalAccountAccess $portal): bool
    {
        if (in_array($this->route()->getActionMethod(), ['claimInvitation', 'teamAccess'], true)) {
            $id = $this->getUser();
            $secret = $this->getPassword();
            if (! $this->isJson() || $this->query->count() || ! is_string($id) || ! Str::isUuid($id)
                || $id !== config('services.novaverse_registration_client') || ! is_string($secret)
                || $secret === '' || strlen($secret) > 1024) {
                return false;
            }
            $client = OAuthClient::query()->where('IsActive', true)->whereNull('DeveloperOwnerId')->find($id);

            return $client?->getKey() === $id && ! $portal->allows($client) && Hash::check($secret, $client->ClientSecretHash);
        }
        $id = $this->json('client_id');
        $secret = $this->json('client_secret');
        if (! $this->isJson() || $this->query->count() || ! is_string($id) || ! Str::isUuid($id)
            || ! is_string($secret) || ! preg_match('/\A[A-Za-z0-9_-]{43}\z/', $secret)) {
            return false;
        }
        $client = OAuthClient::query()->find($id);

        return $client && $portal->allows($client) && Hash::check($secret, $client->ClientSecretHash);
    }

    public function rules(): array
    {
        if ($this->route()->getActionMethod() === 'teamAccess') {
            return ['ticket' => ['required', 'string', 'size:64', 'alpha_num:ascii'], 'subject' => ['required', 'uuid']];
        }
        $base = ['identifier' => ['required', 'string', 'max:254']];
        if ($this->route()->getActionMethod() === 'check') {
            return $base;
        }

        return $base + [
            'code' => ['required', 'string', 'regex:/\A[0-9]{10}\z/'],
            'password' => ['required', 'string', 'min:12', 'max:72', 'regex:/\A[^\x00\r\n]{12,72}\z/'],
        ];
    }
}
