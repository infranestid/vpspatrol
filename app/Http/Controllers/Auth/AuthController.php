<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use App\Models\AuditLog;
use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;
use Inertia\Inertia;
use Inertia\Response;

class AuthController extends Controller
{
    public function showLogin(): Response|RedirectResponse
    {
        if (User::count() === 0) {
            return redirect()->route('setup');
        }

        return Inertia::render('Auth/Login');
    }

    public function login(Request $request): RedirectResponse
    {
        $credentials = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);

        if (! Auth::attempt($credentials, $request->boolean('remember'))) {
            return back()
                ->withErrors(['email' => 'Invalid email or password.'])
                ->onlyInput('email');
        }

        $request->session()->regenerate();
        AuditLog::record('auth.login', 'user', $request->user()?->email);

        return redirect()->intended(route('dashboard'));
    }

    public function showSetup(): Response|RedirectResponse
    {
        // Lock initial setup once at least one admin user exists
        if (User::count() > 0) {
            return redirect()->route('login');
        }

        return Inertia::render('Auth/Setup');
    }

    public function setup(Request $request): RedirectResponse
    {
        if (User::count() > 0) {
            return redirect()->route('login');
        }

        $validated = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'confirmed', Password::min(8)],
        ]);

        $user = User::create([
            'name' => trim($validated['name']),
            'email' => strtolower(trim($validated['email'])),
            'password' => Hash::make($validated['password']),
        ]);

        Auth::login($user);
        $request->session()->regenerate();
        AuditLog::record('auth.setup', 'user', $user->email, ['role' => 'admin'], $user);

        return redirect()
            ->route('dashboard')
            ->with('success', 'Admin account created. Welcome to VPSPatrol!');
    }

    public function logout(Request $request): RedirectResponse
    {
        AuditLog::record('auth.logout', 'user', $request->user()?->email);
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login');
    }
}
