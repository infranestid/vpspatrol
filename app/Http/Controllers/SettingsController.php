<?php

namespace App\Http\Controllers;

use App\Models\AuditLog;
use App\Models\User;
use App\Services\FleetCacheService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;
use Inertia\Inertia;
use Inertia\Response;

class SettingsController extends Controller
{
    public function index(Request $request): Response
    {
        $user = $request->user();
        $isAdmin = $user && $user->isAdmin();

        $users = $isAdmin
            ? User::orderBy('id')->get()->map(fn (User $u): array => [
                'id' => $u->id,
                'name' => $u->name,
                'email' => $u->email,
                'role' => $u->role ?? User::ROLE_ADMIN,
                'created_at' => $u->created_at?->toIso8601String(),
            ])->all()
            : [];

        $enrollmentKey = (string) config('vpspatrol.enrollment_key', '');
        $maskedEnrollmentKey = $enrollmentKey !== ''
            ? substr($enrollmentKey, 0, 6).str_repeat('•', 12).substr($enrollmentKey, -4)
            : null;

        $apiTokens = $user
            ? $user->tokens()->latest()->get()->map(fn ($t): array => [
                'id' => $t->id,
                'name' => $t->name,
                'abilities' => $t->abilities ?? [],
                'last_used_at' => $t->last_used_at?->toIso8601String(),
                'created_at' => $t->created_at?->toIso8601String(),
            ])->all()
            : [];

        return Inertia::render('Settings/Index', [
            'users' => $users,
            'apiTokens' => $apiTokens,
            'baseUrl' => rtrim($request->getSchemeAndHttpHost(), '/'),
            'system' => [
                'edition' => (string) config('vpspatrol.edition', 'selfhost'),
                'osv_match_mode' => (string) config('vpspatrol.osv.match_mode', 'local_first'),
                'cache_store' => (string) config('cache.default'),
                'session_driver' => (string) config('session.driver'),
                'queue_connection' => (string) config('queue.default'),
                'enrollment_configured' => $enrollmentKey !== '',
                'masked_enrollment_key' => $isAdmin ? $maskedEnrollmentKey : null,
                'nvd_api_key_configured' => ! empty(config('vpspatrol.nvd.api_key')),
            ],
        ]);
    }

    public function updatePassword(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'current_password' => ['required', 'string'],
            'password' => ['required', 'confirmed', Password::min(8)],
        ]);

        /** @var User $user */
        $user = $request->user();

        if (! Hash::check($validated['current_password'], $user->password)) {
            return back()->withErrors([
                'current_password' => 'Current password does not match.',
            ]);
        }

        $user->update([
            'password' => $validated['password'],
        ]);
        AuditLog::record('user.password_updated', 'user', $user->email);

        return back()->with('success', 'Your password has been updated.');
    }

    public function storeUser(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'role' => ['required', 'in:admin,viewer'],
            'password' => ['required', 'confirmed', Password::min(8)],
        ]);

        $newUser = User::create([
            'name' => trim($validated['name']),
            'email' => strtolower(trim($validated['email'])),
            'role' => $validated['role'],
            'password' => $validated['password'],
        ]);
        AuditLog::record('user.created', 'user', $newUser->email, ['role' => $newUser->role]);

        return back()->with('success', "User '{$newUser->name}' ({$newUser->role}) created.");
    }

    public function updateUserRole(Request $request, User $user): RedirectResponse
    {
        $validated = $request->validate([
            'role' => ['required', 'in:admin,viewer'],
        ]);

        if ($user->id === $request->user()?->id && $validated['role'] !== User::ROLE_ADMIN) {
            return back()->with('error', 'You cannot demote your own admin account.');
        }

        if ($user->isAdmin() && $validated['role'] !== User::ROLE_ADMIN) {
            $adminCount = User::where('role', User::ROLE_ADMIN)->count();
            if ($adminCount <= 1) {
                return back()->with('error', 'At least one Admin account must remain active.');
            }
        }

        $user->update(['role' => $validated['role']]);
        AuditLog::record('user.role_updated', 'user', $user->email, ['role' => $validated['role']]);

        return back()->with('success', "Updated role for '{$user->name}' to {$validated['role']}.");
    }

    public function destroyUser(Request $request, User $user): RedirectResponse
    {
        if ($user->id === $request->user()?->id) {
            return back()->with('error', 'You cannot delete your own account.');
        }

        if ($user->isAdmin() && User::where('role', User::ROLE_ADMIN)->count() <= 1) {
            return back()->with('error', 'Cannot delete the last remaining Admin account.');
        }

        $name = $user->name;
        $email = $user->email;
        $user->delete();
        AuditLog::record('user.deleted', 'user', $email, ['name' => $name]);

        return back()->with('success', "User '{$name}' removed.");
    }

    public function flushCache(): RedirectResponse
    {
        FleetCacheService::flush();

        return back()->with('success', 'Dashboard & Cyber Risk Index Redis cache flushed.');
    }

    public function storeApiToken(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:80'],
        ]);

        /** @var User $user */
        $user = $request->user();
        $tokenName = trim($validated['name']);
        $plainText = $user->createToken($tokenName, ['read'])->plainTextToken;

        AuditLog::record('token.created', 'api_token', $tokenName, ['abilities' => ['read']]);

        return back()
            ->with('success', "Read-only API token '{$tokenName}' created. Copy it now — it won't be shown again.")
            ->with('generatedApiToken', $plainText);
    }

    public function destroyApiToken(Request $request, int $tokenId): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        $token = $user->tokens()->where('id', $tokenId)->firstOrFail();
        $name = $token->name;
        $token->delete();

        AuditLog::record('token.revoked', 'api_token', $name);

        return back()->with('success', "API token '{$name}' revoked.");
    }
}
