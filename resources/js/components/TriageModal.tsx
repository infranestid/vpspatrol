import * as React from 'react';
import { router } from '@inertiajs/react';
import {
    CheckCircle2,
    Clock,
    ShieldAlert,
    ShieldOff,
    Wrench,
    X,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { TriageStatus } from '@/types';

export function TriageStatusBadge({
    status,
    isSnoozeExpired = false,
}: {
    status: TriageStatus;
    isSnoozeExpired?: boolean;
}) {
    if (isSnoozeExpired) {
        return (
            <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-300">
                <Clock className="h-3 w-3" />
                Snooze Expired
            </span>
        );
    }

    switch (status) {
        case 'in_progress':
            return (
                <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-300">
                    <Wrench className="h-3 w-3" />
                    In Progress
                </span>
            );
        case 'accepted_risk':
        case 'ignored':
            return (
                <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-300">
                    <ShieldOff className="h-3 w-3" />
                    Accepted Risk
                </span>
            );
        case 'false_positive':
            return (
                <span className="inline-flex items-center gap-1 rounded border border-slate-600/80 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-300">
                    <CheckCircle2 className="h-3 w-3" />
                    False Positive
                </span>
            );
        default:
            return null;
    }
}

export interface TriageTarget {
    mode: 'single' | 'bulk';
    endpoint: string;
    title: string;
    subtitle: string;
    currentStatus: TriageStatus;
    currentNote?: string | null;
}

interface TriageModalProps {
    target: TriageTarget | null;
    onClose: () => void;
}

const STATUS_OPTIONS: Array<{
    value: 'open' | 'in_progress' | 'accepted_risk' | 'false_positive';
    label: string;
    desc: string;
    tone: string;
}> = [
    {
        value: 'open',
        label: 'Open',
        desc: 'Active risk — counted in Risk Index & triggers alerts.',
        tone: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    },
    {
        value: 'in_progress',
        label: 'In Progress',
        desc: 'Patching scheduled / maintenance ticket opened.',
        tone: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
    },
    {
        value: 'accepted_risk',
        label: 'Accepted Risk',
        desc: 'Mitigated or tolerated — muted from alerts & Risk Index until expiry.',
        tone: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    },
    {
        value: 'false_positive',
        label: 'False Positive',
        desc: 'Not actually vulnerable (e.g. distro backport) — muted permanently.',
        tone: 'border-slate-500/50 bg-slate-800/80 text-slate-200',
    },
];

export function TriageModal({ target, onClose }: TriageModalProps) {
    const normalizedInitial =
        target?.currentStatus === 'ignored'
            ? 'accepted_risk'
            : target?.currentStatus === 'in_progress' ||
                target?.currentStatus === 'accepted_risk' ||
                target?.currentStatus === 'false_positive'
              ? target.currentStatus
              : 'open';

    const [status, setStatus] = React.useState<
        'open' | 'in_progress' | 'accepted_risk' | 'false_positive'
    >(normalizedInitial);
    const [note, setNote] = React.useState(target?.currentNote ?? '');
    const [snoozeDays, setSnoozeDays] = React.useState<string>('30');
    const [saving, setSaving] = React.useState(false);

    React.useEffect(() => {
        if (!target) return;
        const initStatus =
            target.currentStatus === 'ignored'
                ? 'accepted_risk'
                : target.currentStatus === 'in_progress' ||
                    target.currentStatus === 'accepted_risk' ||
                    target.currentStatus === 'false_positive'
                  ? target.currentStatus
                  : 'open';
        setStatus(initStatus);
        setNote(target.currentNote ?? '');
        setSnoozeDays('30');
    }, [target]);

    if (!target) {
        return null;
    }

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setSaving(true);

        router.patch(
            target.endpoint,
            {
                status,
                triage_note: note.trim() || null,
                snooze_days:
                    status === 'accepted_risk' && snoozeDays !== 'none'
                        ? Number(snoozeDays)
                        : null,
            },
            {
                preserveScroll: true,
                onSuccess: () => onClose(),
                onFinish: () => setSaving(false),
            }
        );
    };

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
            <div className="w-full max-w-lg rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
                <div className="flex items-start justify-between border-b border-slate-800 px-5 py-4">
                    <div>
                        <div className="flex items-center gap-2 text-sm font-semibold text-white">
                            <ShieldAlert className="h-4 w-4 text-cyan-400" />
                            {target.title}
                        </div>
                        <p className="mt-0.5 font-mono text-xs text-slate-400">
                            {target.subtitle}
                        </p>
                    </div>
                    <button
                        type="button"
                        onClick={onClose}
                        className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
                    >
                        <X className="h-4 w-4" />
                    </button>
                </div>

                <form onSubmit={handleSubmit} className="space-y-4 p-5">
                    <div className="space-y-2">
                        <label className="text-xs font-medium uppercase tracking-wider text-slate-400">
                            Triage Status
                        </label>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                            {STATUS_OPTIONS.map((opt) => (
                                <button
                                    key={opt.value}
                                    type="button"
                                    onClick={() => setStatus(opt.value)}
                                    className={`rounded-lg border p-3 text-left transition-all cursor-pointer ${
                                        status === opt.value
                                            ? `${opt.tone} ring-1 ring-current`
                                            : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                                    }`}
                                >
                                    <div className="text-xs font-semibold">{opt.label}</div>
                                    <div className="mt-0.5 text-[11px] opacity-80">
                                        {opt.desc}
                                    </div>
                                </button>
                            ))}
                        </div>
                    </div>

                    {status === 'accepted_risk' && (
                        <div className="space-y-1.5">
                            <label className="text-xs font-medium text-slate-300">
                                Snooze / Review Expiry
                            </label>
                            <select
                                value={snoozeDays}
                                onChange={(e) => setSnoozeDays(e.target.value)}
                                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                            >
                                <option value="7">7 days (auto-reopen after 1 week)</option>
                                <option value="14">14 days (auto-reopen after 2 weeks)</option>
                                <option value="30">30 days (recommended review cycle)</option>
                                <option value="60">60 days</option>
                                <option value="90">90 days (quarterly review)</option>
                                <option value="none">No expiry (permanent risk acceptance)</option>
                            </select>
                        </div>
                    )}

                    <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300">
                            Justification / Ticket Note{' '}
                            <span className="text-slate-500">(optional)</span>
                        </label>
                        <textarea
                            rows={3}
                            value={note}
                            onChange={(e) => setNote(e.target.value)}
                            placeholder="e.g. Mitigated by internal firewall, scheduled for Sunday maintenance window (JIRA-412)..."
                            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                        />
                    </div>

                    <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
                        <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            onClick={onClose}
                            disabled={saving}
                        >
                            Cancel
                        </Button>
                        <Button type="submit" size="sm" disabled={saving}>
                            {saving
                                ? 'Saving...'
                                : target.mode === 'bulk'
                                  ? 'Apply to All Affected Servers'
                                  : 'Save Triage'}
                        </Button>
                    </div>
                </form>
            </div>
        </div>
    );
}
