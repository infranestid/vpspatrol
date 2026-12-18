import * as React from 'react';
import { Head, useForm, usePage } from '@inertiajs/react';
import { Lock, ShieldAlert } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import type { SharedPageProps } from '@/types';

export default function Login() {
    const { props } = usePage<SharedPageProps>();
    const appName = props.appName || 'VPSPatrol';

    const { data, setData, post, processing, errors } = useForm({
        email: '',
        password: '',
        remember: true,
    });

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        post('/login');
    };

    return (
        <div className="relative flex min-h-screen items-center justify-center bg-slate-950 p-4 text-slate-100">
            <Head title="Sign In" />
            <div className="pointer-events-none fixed inset-x-0 top-0 h-72 bg-gradient-to-b from-cyan-500/10 via-slate-950/0 to-transparent" />

            <div className="relative w-full max-w-md space-y-6">
                <div className="flex flex-col items-center text-center">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-500/15 ring-1 ring-cyan-500/40">
                        <ShieldAlert className="h-6 w-6 text-cyan-400" />
                    </div>
                    <h1 className="mt-3 text-xl font-bold tracking-tight text-white">{appName}</h1>
                    <p className="mt-1 font-mono text-xs uppercase tracking-widest text-cyan-400/80">
                        Multi-Server CVE &amp; KEV Radar
                    </p>
                </div>

                <Card>
                    <CardHeader className="border-b border-slate-800/80">
                        <CardTitle className="flex items-center gap-2">
                            <Lock className="h-4 w-4 text-cyan-400" />
                            Admin Sign In
                        </CardTitle>
                        <CardDescription>
                            Masuk untuk mengelola fleet Linux, CVE, dan alert channel Anda.
                        </CardDescription>
                    </CardHeader>

                    <CardContent className="pt-5">
                        <form onSubmit={handleSubmit} className="space-y-4">
                            <div className="space-y-1.5">
                                <label className="text-xs font-medium text-slate-300">Email</label>
                                <Input
                                    type="email"
                                    value={data.email}
                                    onChange={(e) => setData('email', e.target.value)}
                                    placeholder="admin@example.com"
                                    required
                                    autoFocus
                                />
                                {errors.email && (
                                    <p className="text-xs text-rose-400">{errors.email}</p>
                                )}
                            </div>

                            <div className="space-y-1.5">
                                <label className="text-xs font-medium text-slate-300">
                                    Password
                                </label>
                                <Input
                                    type="password"
                                    value={data.password}
                                    onChange={(e) => setData('password', e.target.value)}
                                    placeholder="••••••••"
                                    required
                                />
                                {errors.password && (
                                    <p className="text-xs text-rose-400">{errors.password}</p>
                                )}
                            </div>

                            <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={data.remember}
                                    onChange={(e) => setData('remember', e.target.checked)}
                                    className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-cyan-500/40"
                                />
                                Keep me signed in
                            </label>

                            <Button type="submit" className="w-full" disabled={processing}>
                                {processing ? 'Signing in...' : 'Sign In'}
                            </Button>
                        </form>
                    </CardContent>
                </Card>
            </div>
        </div>
    );
}
