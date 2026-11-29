<?php

namespace App\Http\Requests\v1;

use Closure;
use Illuminate\Foundation\Http\FormRequest;

final class CompletePasswordResetRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'token' => ['required', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'password' => ['bail', 'required', 'string', 'min:12', 'max:72', 'confirmed', static function (string $attribute, mixed $value, Closure $fail): void {
                if (strlen($value) > 72 || str_contains($value, "\0")) {
                    $fail('Use a password of up to 72 UTF-8 bytes.');
                }
            }],
            'password_confirmation' => ['required', 'string', 'max:72'],
        ];
    }
}
