import * as React from 'react';
import { Head, router, useForm, usePage } from '@inertiajs/react';
import {
    Check,
    Copy,
    KeyRound,
    Lock,
    RefreshCw,
    ServerCog,
    Shield,
    Trash2,
    UserPlus,
    Users,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { formatRelativeTime } from '@/lib/utils';
import type { SharedPageProps } from '@/types';

interface TeamUser {
    id: number;
    name: string;
    email: string;
    role: 'admin' | 'viewer' | string;
    created_at: string | null;
}

interface ApiTokenItem {
    id: number;
    name: string;
    abilities: string[];
    last_used_at: string | null;
    created_at: string | null;
}

interface SettingsIndexProps {
    users: TeamUser[];
    apiTokens: ApiTokenItem[];
    baseUrl: string;
    system: {
        edition: string;
        osv_match_mode: string;
        cache_store: string;
        session_driver: string;
        queue_connection: string;
        enrollment_configured: boolean;
        masked_enrollment_key: string | null;
        nvd_api_key_configured: boolean;
    };
}

export default function SettingsIndex({
    users,
    apiTokens,
    baseUrl,
    system,
}: SettingsIndexProps) {
    const { props } = usePage<SharedPageProps>();
    const currentUser = props.auth?.user;
    const generatedApiToken = props.flash?.generatedApiToken;
    const isAdmin = currentUser?.is_admin ?? true;
    const [flushing, setFlushing] = React.useState(false);
    const [copiedToken, setCopiedToken] = React.useState(false);

    const tokenForm = useForm({
        name: '',
    });

    const handleCreateToken = (e: React.FormEvent) => {
        e.preventDefault();
        tokenForm.post('/settings/tokens', {
            preserveScroll: true,
            onSuccess: () => tokenForm.reset(),
        });
    };

    const handleRevokeToken = (token: ApiTokenItem) => {
        if (!window.confirm(`Revoke API token "${token.name}"? Integrations using it will stop working.`)) {
            return;
        }
        router.delete(`/settings/tokens/${token.id}`, { preserveScroll: true });
    };

    const passwordForm = useForm({
        current_password: '',
        password: '',
        password_confirmation: '',
    });

    const userForm = useForm({
        name: '',
        email: '',
        role: 'viewer' as 'admin' | 'viewer',
        password: '',
        password_confirmation: '',
    });

    const handlePasswordUpdate = (e: React.FormEvent) => {
        e.preventDefault();
        passwordForm.put('/settings/password', {
            preserveScroll: true,
            onSuccess: () => passwordForm.reset(),
        });
    };

    const handleCreateUser = (e: React.FormEvent) => {
        e.preventDefault();
        userForm.post('/settings/users', {
            preserveScroll: true,
            onSuccess: () => userForm.reset('name', 'email', 'password', 'password_confirmation'),
        });
    };

    const handleRoleChange = (user: TeamUser, nextRole: 'admin' | 'viewer') => {
        router.patch(
            `/settings/users/${user.id}/role`,
            { role: nextRole },
            { preserveScroll: true }
        );
    };

    const handleDeleteUser = (user: TeamUser) => {
        if (!window.confirm(`Remove user "${user.name}" (${user.email}) permanently?`)) {
            return;
        }
        router.delete(`/settings/users/${user.id}`, { preserveScroll: true });
    };

    const handleFlushCache = () => {
        setFlushing(true);
        router.post(
            '/settings/cache/flush',
            {},
            {
                preserveScroll: true,
                onFinish: () => setFlushing(false),
            }
        );
    };

    return (
        <AppLayout>
            <Head title="Settings & Team Management" />

            <div className="space-y-6">
                <div>
                    <h1 className="text-2xl font-bold tracking-tight text-white">
                        Settings &amp; User Management
                    </h1>
                    <p className="mt-1 text-sm text-slate-400">
                        Manage team accounts (Admin / Read-Only Viewer), account security, and
                        runtime engine configuration.
                    </p>
                </div>

                {/* System & Runtime Strip */}
                <Card>
                    <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 sm:flex-row sm:items-center sm:justify-between">
                        <div>
                            <CardTitle className="flex items-center gap-2">
                                <ServerCog className="h-4 w-4 text-cyan-400" />
                                Runtime &amp; Infrastructure Status
                            </CardTitle>
                            <CardDescription className="mt-1">
                                Active drivers, edition mode, and fleet enrollment status.
                            </CardDescription>
                        </div>
                        {isAdmin && (
                            <Button
                                size="sm"
                                variant="secondary"
                                onClick={handleFlushCache}
                                disabled={flushing}
                            >
                                <RefreshCw
                                    className={`h-3.5 w-3.5 ${flushing ? 'animate-spin' : ''}`}
                                />
                                Flush Redis Cache
                            </Button>
                        )}
                    </CardHeader>
                    <CardContent className="grid gap-3 pt-4 sm:grid-cols-2 lg:grid-cols-4">
                        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                            <div className="text-[11px] uppercase tracking-wider text-slate-500">
                                Edition / Matcher
                            </div>
                            <div className="mt-1 font-mono text-xs text-slate-100">
                                {system.edition} •{' '}
                                <span className="text-cyan-400">{system.osv_match_mode}</span>
                            </div>
                        </div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                            <div className="text-[11px] uppercase tracking-wider text-slate-500">
                                Redis Stack
                            </div>
                            <div className="mt-1 font-mono text-xs text-emerald-300">
                                Cache: {system.cache_store} | Queue: {system.queue_connection} |
                                Sess: {system.session_driver}
                            </div>
                        </div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                            <div className="text-[11px] uppercase tracking-wider text-slate-500">
                                Enrollment Key
                            </div>
                            <div className="mt-1 font-mono text-xs text-slate-200">
                                {system.enrollment_configured
                                    ? system.masked_enrollment_key || 'Configured'
                                    : 'Not configured'}
                            </div>
                        </div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                            <div className="text-[11px] uppercase tracking-wider text-slate-500">
                                NVD API Key
                            </div>
                            <div className="mt-1 font-mono text-xs text-slate-200">
                                {system.nvd_api_key_configured ? (
                                    <span className="text-emerald-400">Configured (High Rate)</span>
                                ) : (
                                    <span className="text-slate-400">
                                        Public + CVE.org fallback
                                    </span>
                                )}
                            </div>
                        </div>
                    </CardContent>
                </Card>

                <div className="grid gap-6 lg:grid-cols-12">
                    {/* Change Own Password */}
                    <Card className={isAdmin ? 'lg:col-span-5' : 'lg:col-span-6'}>
                        <CardHeader className="border-b border-slate-800/80">
                            <CardTitle className="flex items-center gap-2">
                                <Lock className="h-4 w-4 text-cyan-400" />
                                Change Your Password
                            </CardTitle>
                            <CardDescription>
                                Signed in as{' '}
                                <span className="font-mono text-slate-300">
                                    {currentUser?.email}
                                </span>
                            </CardDescription>
                        </CardHeader>
                        <CardContent className="pt-5">
                            <form onSubmit={handlePasswordUpdate} className="space-y-4">
                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        Current Password
                                    </label>
                                    <Input
                                        type="password"
                                        value={passwordForm.data.current_password}
                                        onChange={(e) =>
                                            passwordForm.setData('current_password', e.target.value)
                                        }
                                        required
                                    />
                                    {passwordForm.errors.current_password && (
                                        <p className="text-xs text-rose-400">
                                            {passwordForm.errors.current_password}
                                        </p>
                                    )}
                                </div>

                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        New Password (min. 8 chars)
                                    </label>
                                    <Input
                                        type="password"
                                        value={passwordForm.data.password}
                                        onChange={(e) =>
                                            passwordForm.setData('password', e.target.value)
                                        }
                                        required
                                    />
                                    {passwordForm.errors.password && (
                                        <p className="text-xs text-rose-400">
                                            {passwordForm.errors.password}
                                        </p>
                                    )}
                                </div>

                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        Confirm New Password
                                    </label>
                                    <Input
                                        type="password"
                                        value={passwordForm.data.password_confirmation}
                                        onChange={(e) =>
                                            passwordForm.setData(
                                                'password_confirmation',
                                                e.target.value
                                            )
                                        }
                                        required
                                    />
                                </div>

                                <Button
                                    type="submit"
                                    className="w-full"
                                    disabled={passwordForm.processing}
                                >
                                    <KeyRound className="h-3.5 w-3.5" />
                                    {passwordForm.processing ? 'Updating...' : 'Update Password'}
                                </Button>
                            </form>
                        </CardContent>
                    </Card>

                    {/* Admin-Only Team Management */}
                    {isAdmin && (
                        <Card className="lg:col-span-7">
                            <CardHeader className="border-b border-slate-800/80">
                                <CardTitle className="flex items-center gap-2">
                                    <Users className="h-4 w-4 text-cyan-400" />
                                    Team Members &amp; Roles ({users.length})
                                </CardTitle>
                                <CardDescription>
                                    <strong>Admin</strong> has full access. <strong>Viewer</strong>{' '}
                                    can inspect servers, CVEs, triage findings, and export
                                    reports/SBOMs without modifying infrastructure or users.
                                </CardDescription>
                            </CardHeader>

                            <CardContent className="space-y-5 pt-5">
                                {/* Add User Form */}
                                <form
                                    onSubmit={handleCreateUser}
                                    className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/70 p-4"
                                >
                                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-400">
                                        <UserPlus className="h-3.5 w-3.5" />
                                        Add Team Member
                                    </div>
                                    <div className="grid gap-3 sm:grid-cols-3">
                                        <Input
                                            value={userForm.data.name}
                                            onChange={(e) =>
                                                userForm.setData('name', e.target.value)
                                            }
                                            placeholder="Full name"
                                            required
                                        />
                                        <Input
                                            type="email"
                                            value={userForm.data.email}
                                            onChange={(e) =>
                                                userForm.setData('email', e.target.value)
                                            }
                                            placeholder="email@company.com"
                                            required
                                        />
                                        <select
                                            value={userForm.data.role}
                                            onChange={(e) =>
                                                userForm.setData(
                                                    'role',
                                                    e.target.value as 'admin' | 'viewer'
                                                )
                                            }
                                            className="flex h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/80 px-3 text-xs text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
                                        >
                                            <option value="viewer">Viewer (Read-Only)</option>
                                            <option value="admin">Admin (Full Access)</option>
                                        </select>
                                    </div>
                                    <div className="grid gap-3 sm:grid-cols-3">
                                        <Input
                                            type="password"
                                            value={userForm.data.password}
                                            onChange={(e) =>
                                                userForm.setData('password', e.target.value)
                                            }
                                            placeholder="Password (min 8)"
                                            required
                                        />
                                        <Input
                                            type="password"
                                            value={userForm.data.password_confirmation}
                                            onChange={(e) =>
                                                userForm.setData(
                                                    'password_confirmation',
                                                    e.target.value
                                                )
                                            }
                                            placeholder="Confirm password"
                                            required
                                        />
                                        <Button
                                            type="submit"
                                            size="sm"
                                            disabled={userForm.processing}
                                        >
                                            {userForm.processing ? 'Adding...' : 'Add User'}
                                        </Button>
                                    </div>
                                    {(userForm.errors.email || userForm.errors.password) && (
                                        <p className="text-xs text-rose-400">
                                            {userForm.errors.email || userForm.errors.password}
                                        </p>
                                    )}
                                </form>

                                {/* Users Table */}
                                <div className="divide-y divide-slate-800/70">
                                    {users.map((u) => {
                                        const isSelf = u.id === currentUser?.id;
                                        return (
                                            <div
                                                key={u.id}
                                                className="flex flex-wrap items-center justify-between gap-3 py-3"
                                            >
                                                <div>
                                                    <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                                                        <Shield className="h-3.5 w-3.5 text-cyan-400" />
                                                        {u.name}
                                                        {isSelf && (
                                                            <Badge variant="secondary">You</Badge>
                                                        )}
                                                    </div>
                                                    <div className="font-mono text-xs text-slate-400">
                                                        {u.email} • Added{' '}
                                                        {formatRelativeTime(u.created_at)}
                                                    </div>
                                                </div>

                                                <div className="flex items-center gap-2">
                                                    <select
                                                        value={u.role}
                                                        disabled={isSelf}
                                                        onChange={(e) =>
                                                            handleRoleChange(
                                                                u,
                                                                e.target.value as
                                                                    | 'admin'
                                                                    | 'viewer'
                                                            )
                                                        }
                                                        className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-200 disabled:opacity-50"
                                                    >
                                                        <option value="admin">admin</option>
                                                        <option value="viewer">viewer</option>
                                                    </select>

                                                    {!isSelf && (
                                                        <Button
                                                            size="icon"
                                                            variant="ghost"
                                                            className="h-8 w-8 text-slate-400 hover:text-rose-400"
                                                            onClick={() => handleDeleteUser(u)}
                                                            title="Remove user"
                                                        >
                                                            <Trash2 className="h-4 w-4" />
                                                        </Button>
                                                    )}
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            </CardContent>
                        </Card>
                    )}
                </div>

                {/* Read-Only Integration API Tokens */}
                <Card>
                    <CardHeader className="border-b border-slate-800/80">
                        <CardTitle className="flex items-center gap-2">
                            <KeyRound className="h-4 w-4 text-cyan-400" />
                            Read-Only Integration API Tokens ({apiTokens.length})
                        </CardTitle>
                        <CardDescription>
                            Generate Sanctum tokens with <code className="text-cyan-300">read</code>{' '}
                            scope for Grafana, Zabbix, Uptime Kuma, or n8n. Endpoints:{' '}
                            <code className="text-slate-300">GET /api/v1/summary</code>,{' '}
                            <code className="text-slate-300">GET /api/v1/servers</code>,{' '}
                            <code className="text-slate-300">GET /api/v1/vulnerabilities</code>,{' '}
                            <code className="text-slate-300">GET /api/v1/health</code> (public).
                        </CardDescription>
                    </CardHeader>

                    <CardContent className="space-y-4 pt-5">
                        {generatedApiToken && (
                            <div className="space-y-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4">
                                <div className="flex items-center justify-between gap-2">
                                    <span className="text-xs font-semibold text-emerald-300">
                                        New Personal API Token (copy now — shown once)
                                    </span>
                                    <Button
                                        size="sm"
                                        variant="secondary"
                                        onClick={async () => {
                                            await navigator.clipboard.writeText(generatedApiToken);
                                            setCopiedToken(true);
                                            setTimeout(() => setCopiedToken(false), 2000);
                                        }}
                                    >
                                        {copiedToken ? (
                                            <>
                                                <Check className="h-3.5 w-3.5 text-emerald-400" />
                                                Copied
                                            </>
                                        ) : (
                                            <>
                                                <Copy className="h-3.5 w-3.5" />
                                                Copy Token
                                            </>
                                        )}
                                    </Button>
                                </div>
                                <code className="block break-all rounded bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-200">
                                    {generatedApiToken}
                                </code>
                                <code className="block overflow-x-auto rounded bg-slate-950/70 px-3 py-1.5 font-mono text-[11px] text-slate-400">
                                    curl -H &quot;Authorization: Bearer {generatedApiToken}&quot;{' '}
                                    {baseUrl}/api/v1/summary
                                </code>
                            </div>
                        )}

                        <form
                            onSubmit={handleCreateToken}
                            className="flex flex-col gap-2 sm:flex-row sm:items-center"
                        >
                            <Input
                                value={tokenForm.data.name}
                                onChange={(e) => tokenForm.setData('name', e.target.value)}
                                placeholder="Token label (e.g. Grafana Dashboard, n8n Workflow)"
                                className="max-w-md"
                                required
                            />
                            <Button type="submit" size="sm" disabled={tokenForm.processing}>
                                <KeyRound className="h-3.5 w-3.5" />
                                {tokenForm.processing ? 'Generating...' : 'Generate Read Token'}
                            </Button>
                        </form>

                        {apiTokens.length > 0 && (
                            <div className="divide-y divide-slate-800/70 rounded-lg border border-slate-800 bg-slate-950/50 px-4">
                                {apiTokens.map((t) => (
                                    <div
                                        key={t.id}
                                        className="flex flex-wrap items-center justify-between gap-2 py-3 text-xs"
                                    >
                                        <div>
                                            <div className="font-medium text-slate-100">
                                                {t.name}{' '}
                                                <span className="ml-1 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                                                    {t.abilities.join(', ') || 'read'}
                                                </span>
                                            </div>
                                            <div className="font-mono text-[10px] text-slate-500">
                                                Created {formatRelativeTime(t.created_at)} • Last
                                                used: {formatRelativeTime(t.last_used_at)}
                                            </div>
                                        </div>
                                        <Button
                                            size="sm"
                                            variant="ghost"
                                            className="text-rose-400 hover:bg-rose-500/10 hover:text-rose-300"
                                            onClick={() => handleRevokeToken(t)}
                                        >
                                            <Trash2 className="h-3.5 w-3.5" />
                                            Revoke
                                        </Button>
                                    </div>
                                ))}
                            </div>
                        )}
                    </CardContent>
                </Card>
            </div>
        </AppLayout>
    );
}
