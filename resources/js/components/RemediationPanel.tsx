import * as React from 'react';
import { AlertCircle, Check, Copy, Flame, Terminal, Wrench } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { RemediationPayload } from '@/types';

interface RemediationPanelProps {
    remediation: RemediationPayload;
}

export function RemediationPanel({ remediation }: RemediationPanelProps) {
    const hasAll = remediation.all_packages.length > 0;
    const hasUrgent = remediation.urgent_packages.length > 0;
    const hasUnfixed = remediation.unfixed_packages.length > 0;

    const [scope, setScope] = React.useState<'urgent' | 'all'>(hasUrgent ? 'urgent' : 'all');
    const [format, setFormat] = React.useState<'bash' | 'ansible'>('bash');
    const [copied, setCopied] = React.useState(false);

    if (!hasAll && !hasUnfixed) {
        return null;
    }

    const activePackages =
        scope === 'urgent' ? remediation.urgent_packages : remediation.all_packages;
    const activeCommand = remediation.commands[scope][format];

    const handleCopy = async () => {
        if (!activeCommand) return;
        await navigator.clipboard.writeText(activeCommand);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
    };

    return (
        <Card className="border-cyan-500/30 bg-gradient-to-br from-slate-900/90 via-slate-900/75 to-cyan-950/20">
            <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                <div>
                    <CardTitle className="flex items-center gap-2 text-cyan-200">
                        <Wrench className="h-4 w-4 text-cyan-400" />
                        Auto-Remediation Command Generator
                        <Badge variant="secondary" className="font-mono uppercase">
                            {remediation.package_manager}
                        </Badge>
                    </CardTitle>
                    <CardDescription className="mt-1">
                        Perintah upgrade siap salin khusus paket yang memiliki{' '}
                        <code className="text-slate-300">fixed_version</code> dari vendor.
                    </CardDescription>
                </div>

                {hasAll && (
                    <div className="flex flex-wrap items-center gap-2">
                        {/* Scope Selector */}
                        <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
                            <button
                                type="button"
                                disabled={!hasUrgent}
                                onClick={() => setScope('urgent')}
                                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-40 ${
                                    scope === 'urgent'
                                        ? 'bg-rose-500/20 text-rose-300'
                                        : 'text-slate-400 hover:text-slate-200'
                                }`}
                            >
                                <Flame className="h-3 w-3 text-rose-400" />
                                Critical &amp; KEV ({remediation.urgent_packages.length})
                            </button>
                            <button
                                type="button"
                                onClick={() => setScope('all')}
                                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                    scope === 'all'
                                        ? 'bg-cyan-500/20 text-cyan-300'
                                        : 'text-slate-400 hover:text-slate-200'
                                }`}
                            >
                                All Patchable ({remediation.all_packages.length})
                            </button>
                        </div>

                        {/* Format Selector */}
                        <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
                            <button
                                type="button"
                                onClick={() => setFormat('bash')}
                                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                    format === 'bash'
                                        ? 'bg-slate-800 text-white'
                                        : 'text-slate-400 hover:text-slate-200'
                                }`}
                            >
                                SSH / Bash
                            </button>
                            <button
                                type="button"
                                onClick={() => setFormat('ansible')}
                                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                    format === 'ansible'
                                        ? 'bg-slate-800 text-white'
                                        : 'text-slate-400 hover:text-slate-200'
                                }`}
                            >
                                Ansible Ad-Hoc
                            </button>
                        </div>
                    </div>
                )}
            </CardHeader>

            <CardContent className="space-y-3 pt-4">
                {activeCommand ? (
                    <>
                        <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-xs text-slate-400">Target packages:</span>
                            {activePackages.slice(0, 12).map((pkg) => (
                                <span
                                    key={pkg}
                                    className="rounded border border-slate-700/80 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
                                >
                                    {pkg}
                                </span>
                            ))}
                            {activePackages.length > 12 && (
                                <span className="font-mono text-[11px] text-slate-400">
                                    +{activePackages.length - 12} more
                                </span>
                            )}
                        </div>

                        <div className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3 sm:flex-row sm:items-center sm:justify-between">
                            <div className="flex min-w-0 items-start gap-2 font-mono text-xs text-emerald-300">
                                <Terminal className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                                <code className="break-all leading-relaxed">{activeCommand}</code>
                            </div>
                            <Button
                                size="sm"
                                variant="secondary"
                                className="shrink-0"
                                onClick={handleCopy}
                            >
                                {copied ? (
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
                    </>
                ) : (
                    <div className="text-xs text-slate-400">
                        Tidak ada paket dengan patch tersedia untuk filter ini.
                    </div>
                )}

                {hasUnfixed && (
                    <div className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-200/90">
                        <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                        <span>
                            <strong>{remediation.unfixed_packages.length} paket</strong> belum
                            memiliki rilis <code>fixed_version</code> dari vendor:{' '}
                            <code className="font-mono text-amber-300">
                                {remediation.unfixed_packages.slice(0, 6).join(', ')}
                                {remediation.unfixed_packages.length > 6 ? ' ...' : ''}
                            </code>
                        </span>
                    </div>
                )}
            </CardContent>
        </Card>
    );
}
