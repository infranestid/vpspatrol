import * as React from 'react';
import { router } from '@inertiajs/react';
import {
    BellRing,
    Bug,
    ClipboardList,
    Database,
    FileText,
    Flame,
    LayoutDashboard,
    Search,
    Server,
    Settings,
    ShieldOff,
    Terminal,
} from 'lucide-react';

interface CommandItem {
    id: string;
    label: string;
    hint: string;
    href: string;
    icon: React.ComponentType<{ className?: string }>;
}

const NAV_COMMANDS: CommandItem[] = [
    { id: 'overview', label: 'Overview Dashboard', hint: 'Cyber Risk Index & KPIs', href: '/', icon: LayoutDashboard },
    { id: 'servers', label: 'Servers Fleet', hint: 'Manage Linux VPS nodes', href: '/servers', icon: Server },
    { id: 'explorer', label: 'Global CVE Explorer', hint: 'Cross-fleet blast radius', href: '/vulnerabilities', icon: Bug },
    { id: 'kev', label: 'CISA KEV Radar', hint: 'Actively exploited CVEs', href: '/vulnerabilities?kev_only=1', icon: Flame },
    { id: 'accepted', label: 'Accepted Risk & Snoozes', hint: 'Triaged findings review', href: '/vulnerabilities?status=accepted_risk', icon: ShieldOff },
    { id: 'report', label: 'Executive Audit Report (PDF)', hint: 'Printable compliance report', href: '/reports/executive', icon: FileText },
    { id: 'audit', label: 'Audit & Activity Log', hint: 'ISO 27001 / SOC 2 trail', href: '/audit-log', icon: ClipboardList },
    { id: 'deploy', label: 'Fleet Deploy (Ansible)', hint: 'Agent & playbooks', href: '/deploy', icon: Terminal },
    { id: 'mirrors', label: 'Feeds & OSV Mirrors', hint: 'Offline mirror & EPSS sync', href: '/deploy#mirrors', icon: Database },
    { id: 'alerts', label: 'Alerting & Integrations', hint: 'Telegram, Discord, Webhook', href: '/alerts', icon: BellRing },
    { id: 'settings', label: 'Settings & API Tokens', hint: 'RBAC team & Read-Only API', href: '/settings', icon: Settings },
];

export function CommandPalette({
    open,
    onClose,
}: {
    open: boolean;
    onClose: () => void;
}) {
    const [query, setQuery] = React.useState('');
    const inputRef = React.useRef<HTMLInputElement>(null);

    React.useEffect(() => {
        if (open) {
            setQuery('');
            setTimeout(() => inputRef.current?.focus(), 20);
        }
    }, [open]);

    if (!open) {
        return null;
    }

    const q = query.trim().toLowerCase();
    const matched = NAV_COMMANDS.filter(
        (item) =>
            !q ||
            item.label.toLowerCase().includes(q) ||
            item.hint.toLowerCase().includes(q)
    );

    const navigate = (href: string) => {
        onClose();
        router.visit(href);
    };

    const handleKeyDown = (e: React.KeyboardEvent) => {
        if (e.key === 'Escape') {
            onClose();
        } else if (e.key === 'Enter') {
            e.preventDefault();
            if (q && (q.startsWith('cve-') || matched.length === 0)) {
                navigate(`/vulnerabilities?search=${encodeURIComponent(query.trim())}`);
            } else if (matched.length > 0) {
                navigate(matched[0].href);
            }
        }
    };

    return (
        <div
            className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/80 px-4 pt-24 backdrop-blur-sm"
            onClick={onClose}
        >
            <div
                className="w-full max-w-lg overflow-hidden rounded-xl border border-slate-700/80 bg-slate-900 shadow-2xl"
                onClick={(e) => e.stopPropagation()}
            >
                <div className="flex items-center gap-3 border-b border-slate-800 px-4 py-3">
                    <Search className="h-4 w-4 shrink-0 text-cyan-400" />
                    <input
                        ref={inputRef}
                        type="text"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        onKeyDown={handleKeyDown}
                        placeholder="Jump to page or search CVE-2024-... / package..."
                        className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
                    />
                    <kbd className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        ESC
                    </kbd>
                </div>

                <div className="max-h-80 overflow-y-auto p-2">
                    {q !== '' && (
                        <button
                            type="button"
                            onClick={() =>
                                navigate(`/vulnerabilities?search=${encodeURIComponent(query.trim())}`)
                            }
                            className="mb-1 flex w-full items-center justify-between rounded-lg bg-cyan-500/10 px-3 py-2 text-left text-xs text-cyan-200 ring-1 ring-cyan-500/30 hover:bg-cyan-500/20 cursor-pointer"
                        >
                            <span className="flex items-center gap-2 font-medium">
                                <Bug className="h-3.5 w-3.5 text-cyan-400" />
                                Search &ldquo;{query.trim()}&rdquo; in Global CVE Explorer
                            </span>
                            <span className="font-mono text-[10px] text-cyan-400">Enter ↵</span>
                        </button>
                    )}

                    {matched.map((item) => {
                        const Icon = item.icon;
                        return (
                            <button
                                key={item.id}
                                type="button"
                                onClick={() => navigate(item.href)}
                                className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs text-slate-200 transition-colors hover:bg-slate-800 cursor-pointer"
                            >
                                <span className="flex items-center gap-2.5">
                                    <Icon className="h-4 w-4 text-slate-400" />
                                    <span className="font-medium">{item.label}</span>
                                </span>
                                <span className="text-[11px] text-slate-500">{item.hint}</span>
                            </button>
                        );
                    })}
                </div>
            </div>
        </div>
    );
}
