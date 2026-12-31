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
