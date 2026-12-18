import * as React from 'react';
import { router } from '@inertiajs/react';
import { Check, Copy, KeyRound, RefreshCw, Terminal } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { AgentScriptPayload } from '@/types';

interface AgentScriptPanelProps {
    serverId: number;
    agentScript: AgentScriptPayload;
    generatedToken: string | null;
}

export function AgentScriptPanel({
    serverId,
    agentScript,
    generatedToken,
}: AgentScriptPanelProps) {
    const [mode, setMode] = React.useState<'install' | 'script' | 'cron'>('install');
    const [copied, setCopied] = React.useState<string | null>(null);
    const [rotating, setRotating] = React.useState(false);

    const copyText = async (key: string, text: string) => {
        await navigator.clipboard.writeText(text);
        setCopied(key);
        setTimeout(() => setCopied(null), 2000);
    };

    const handleRegenerateToken = () => {
        if (
            !window.confirm(
                'Generate a new Sanctum API token? The previous token will be immediately revoked.'
            )
        ) {
            return;
        }

        setRotating(true);
        router.post(
            `/servers/${serverId}/token`,
            {},
            {
                preserveScroll: true,
                onFinish: () => setRotating(false),
            }
        );
    };

    const activeContent =
        mode === 'install'
            ? agentScript.installCommand
            : mode === 'script'
              ? agentScript.script
              : agentScript.cron;

    return (
        <div className="space-y-4">
            {generatedToken ? (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                            <div className="flex items-center gap-2 text-sm font-semibold text-amber-300">
                                <KeyRound className="h-4 w-4" />
                                New Sanctum API Token Generated (Shown Once)
                            </div>
                            <p className="text-xs text-amber-200/80">
                                Copy this token or the pre-filled command below now. For security,
                                the raw token is never stored in plain text.
                            </p>
                        </div>
                        <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => copyText('token', generatedToken)}
                        >
                            {copied === 'token' ? (
                                <>
                                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                                    Copied Token
                                </>
                            ) : (
                                <>
                                    <Copy className="h-3.5 w-3.5" />
                                    Copy Token
                                </>
                            )}
                        </Button>
                    </div>
                    <pre className="mt-3 overflow-x-auto rounded-lg border border-amber-500/20 bg-slate-950/90 px-3 py-2 font-mono text-xs text-amber-200">
                        {generatedToken}
                    </pre>
                </div>
            ) : (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3">
                    <div className="text-xs text-slate-400">
                        Need a fresh token embedded directly into the agent script? Rotate the
                        server&apos;s Sanctum token below.
                    </div>
                    <Button
                        size="sm"
                        variant="outline"
                        onClick={handleRegenerateToken}
                        disabled={rotating}
                    >
                        <RefreshCw className={`h-3.5 w-3.5 ${rotating ? 'animate-spin' : ''}`} />
                        {rotating ? 'Rotating...' : 'Regenerate API Token'}
                    </Button>
                </div>
            )}

            <Card>
                <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                        <CardTitle className="flex items-center gap-2">
                            <Terminal className="h-4 w-4 text-cyan-400" />
                            Lightweight Linux Agent Script Generator
                        </CardTitle>
                        <CardDescription>
                            Supports Debian/Ubuntu (<code>dpkg</code>), RHEL/Rocky/Alma (
                            <code>rpm</code>), and Alpine (<code>apk</code>). Zero dependencies
                            beyond <code>bash</code>, <code>awk</code>, and <code>curl</code>.
                        </CardDescription>
                    </div>

                    <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
                        {(
                            [
                                ['install', 'One-Line Install'],
                                ['script', 'Raw Bash Script'],
                                ['cron', 'Cron Schedule'],
                            ] as const
                        ).map(([key, label]) => (
                            <button
                                key={key}
                                type="button"
                                onClick={() => setMode(key)}
                                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                    mode === key
                                        ? 'bg-cyan-500/20 text-cyan-300'
                                        : 'text-slate-400 hover:text-slate-200'
                                }`}
                            >
                                {label}
                            </button>
                        ))}
                    </div>
                </CardHeader>

                <CardContent className="space-y-3">
                    <div className="flex items-center justify-between text-xs text-slate-400">
                        <span>
                            Target endpoint:{' '}
                            <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-cyan-300">
                                POST {agentScript.endpoint}
                            </code>
                        </span>
                        <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => copyText(mode, activeContent)}
                        >
                            {copied === mode ? (
                                <>
                                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                                    Copied!
                                </>
                            ) : (
                                <>
                                    <Copy className="h-3.5 w-3.5" />
                                    Copy Command
                                </>
                            )}
                        </Button>
                    </div>

                    <pre className="max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-200">
                        <code>{activeContent}</code>
                    </pre>
                </CardContent>
            </Card>
        </div>
    );
}
