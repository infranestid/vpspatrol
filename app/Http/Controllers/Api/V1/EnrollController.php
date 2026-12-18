<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Requests\Api\EnrollRequest;
use App\Models\Server;
use Illuminate\Http\JsonResponse;

class EnrollController extends Controller
{
    /**
     * Auto-enroll a Linux VPS using the global VPSPATROL_ENROLLMENT_KEY.
     * Idempotent by hostname: creates the server if new and issues a scoped Sanctum token.
     */
    public function __invoke(EnrollRequest $request): JsonResponse
    {
        $configuredKey = (string) config('vpspatrol.enrollment_key');

        if ($configuredKey === '') {
            return response()->json([
                'message' => 'Fleet auto-enrollment is disabled. Set VPSPATROL_ENROLLMENT_KEY in .env.',
            ], 503);
        }

        $providedKey = (string) ($request->header('X-Enrollment-Key') ?: $request->bearerToken() ?: '');

        if ($providedKey === '' || ! hash_equals($configuredKey, $providedKey)) {
            return response()->json([
                'message' => 'Invalid enrollment key.',
            ], 401);
        }

        $validated = $request->validated();
        $hostname = trim($validated['hostname']);
        $rotateToken = (bool) ($validated['rotate_token'] ?? false);

        $server = Server::where('hostname', $hostname)->first();
        $created = false;

        if (! $server) {
            $server = Server::create([
                'name' => trim($validated['name'] ?? $hostname),
                'hostname' => $hostname,
                'ip_address' => $validated['ip_address'] ?? $request->ip(),
                'os_distro' => isset($validated['os_distro']) ? strtolower(trim($validated['os_distro'])) : null,
                'os_version' => isset($validated['os_version']) ? trim($validated['os_version']) : null,
                'kernel_version' => isset($validated['kernel_version']) ? trim($validated['kernel_version']) : null,
                'architecture' => $validated['architecture'] ?? null,
                'package_manager' => $validated['package_manager'] ?? null,
                'status' => 'pending',
                'scan_status' => 'idle',
            ]);
            $created = true;
        } else {
            $server->fill(array_filter([
                'ip_address' => $validated['ip_address'] ?? $request->ip(),
                'os_distro' => isset($validated['os_distro']) ? strtolower(trim($validated['os_distro'])) : null,
                'os_version' => isset($validated['os_version']) ? trim($validated['os_version']) : null,
                'kernel_version' => isset($validated['kernel_version']) ? trim($validated['kernel_version']) : null,
                'architecture' => $validated['architecture'] ?? null,
                'package_manager' => $validated['package_manager'] ?? null,
            ], fn ($v) => $v !== null));
            $server->save();
        }

        $hasActiveToken = $server->tokens()->exists();
        $plainTextToken = null;

        if ($created || ! $hasActiveToken || $rotateToken) {
            if ($rotateToken) {
                $server->tokens()->delete();
            }
            $plainTextToken = $server->createToken('agent-ingest', ['ingest'])->plainTextToken;
        }

        return response()->json([
            'status' => $created ? 'enrolled' : ($plainTextToken ? 'token_issued' : 'already_enrolled'),
            'server' => [
                'id' => $server->id,
                'uuid' => $server->uuid,
                'name' => $server->name,
                'hostname' => $server->hostname,
            ],
            'token' => $plainTextToken,
            'ingest_url' => rtrim($request->getSchemeAndHttpHost(), '/').'/api/v1/ingest',
        ], $created ? 201 : 200);
    }
}
