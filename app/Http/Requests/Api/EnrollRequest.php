<?php

namespace App\Http\Requests\Api;

use Illuminate\Foundation\Http\FormRequest;

class EnrollRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'hostname' => ['required', 'string', 'max:255'],
            'name' => ['nullable', 'string', 'max:120'],
            'ip_address' => ['nullable', 'ip'],
            'os_distro' => ['nullable', 'string', 'max:64'],
            'os_version' => ['nullable', 'string', 'max:64'],
            'kernel_version' => ['nullable', 'string', 'max:128'],
            'architecture' => ['nullable', 'string', 'max:32'],
            'package_manager' => ['nullable', 'string', 'in:dpkg,rpm,apk'],
            'rotate_token' => ['nullable', 'boolean'],
        ];
    }
}
