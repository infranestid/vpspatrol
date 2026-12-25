import * as React from 'react';
import { Link, router, usePage } from '@inertiajs/react';
import {
    Activity,
    AlertTriangle,
    BellRing,
    Bug,
    CheckCircle2,
    ClipboardList,
    Database,
    FileText,
    Flame,
    LayoutDashboard,
    LogOut,
    Search,
    Server,
    Settings,
    ShieldAlert,
    ShieldOff,
    Terminal,
} from 'lucide-react';
import { CommandPalette } from '@/components/CommandPalette';
import type { SharedPageProps } from '@/types';

interface AppLayoutProps {
    title?: string;
    children: React.ReactNode;
}

interface NavItem {
    href: string;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    iconClass?: string;
    active: boolean;
    badge?: number;
    badgeTone?: 'neutral' | 'amber' | 'red';
    dot?: boolean;
}

interface NavGroup {
    title: string;
    items: NavItem[];
}

export function AppLayout({ children }: AppLayoutProps) {
    const { url, props } = usePage<SharedPageProps>();
    const flash = props.flash;
    const appName = props.appName || 'VPSPatrol';
    const user = props.auth?.user;
    const stats = props.sidebarStats;
    const [cmdOpen, setCmdOpen] = React.useState(false);

    React.useEffect(() => {
        const onKeyDown = (e: KeyboardEvent) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                setCmdOpen((prev) => !prev);
            }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, []);

    const handleLogout = () => {
        router.post('/logout');
    };

    const isKevView = url.startsWith('/vulnerabilities') && url.includes('kev_only=1');
    const isAcceptedView =
        url.startsWith('/vulnerabilities') && url.includes('status=accepted_risk');
    const isExplorerBase =
        url.startsWith('/vulnerabilities') && !isKevView && !isAcceptedView;

    const navGroups: NavGroup[] = [
        {
            title: 'Monitoring',
            items: [
                {
                    href: '/',
                    label: 'Overview',
                    icon: LayoutDashboard,
                    active: url === '/' || url.startsWith('/?'),
                },
                {
                    href: '/servers',
                    label: 'Servers',
                    icon: Server,
                    active: url.startsWith('/servers'),
                    badge: stats?.servers_count,
                    badgeTone: 'neutral',
                },
                {
                    href: '/vulnerabilities',
                    label: 'CVE Explorer',
                    icon: Bug,
                    active: isExplorerBase,
                    badge: stats?.active_cves,
                    badgeTone: stats && stats.active_cves > 0 ? 'amber' : 'neutral',
                },
                {
                    href: '/vulnerabilities?kev_only=1',
                    label: 'CISA KEV Radar',
                    icon: Flame,
                    iconClass: 'text-red-400',
                    active: isKevView,
                    badge: stats?.kev_findings,
                    badgeTone: stats && stats.kev_findings > 0 ? 'red' : 'neutral',
                },
            ],
        },
        {
            title: 'Governance & Reports',
            items: [
                {
                    href: '/vulnerabilities?status=accepted_risk',
                    label: 'Accepted Risk',
                    icon: ShieldOff,
                    active: isAcceptedView,
                    badge: stats?.accepted_risk_count,
                    badgeTone: 'neutral',
                },
                {
                    href: '/reports/executive',
                    label: 'Executive Report',
                    icon: FileText,
                    active: url.startsWith('/reports/executive'),
                },
                {
                    href: '/audit-log',
                    label: 'Audit Log',
                    icon: ClipboardList,
                    active: url.startsWith('/audit-log'),
                },
            ],
        },
        {
            title: 'Deployment & Feeds',
            items: [
                {
                    href: '/deploy',
                    label: 'Fleet Deploy (Ansible)',
                    icon: Terminal,
                    active: url === '/deploy',
                },
                {
                    href: '/deploy#mirrors',
                    label: 'Feeds & OSV Mirrors',
                    icon: Database,
                    active: url.startsWith('/deploy#mirrors'),
                    dot: (stats?.mirrors_ready_count ?? 0) > 0,
                },
            ],
        },
        {
            title: 'System',
            items: [
                {
                    href: '/alerts',
                    label: 'Alerting',
                    icon: BellRing,
                    active: url.startsWith('/alerts'),
                },
                {
                    href: '/settings',
                    label: 'Settings & Team',
                    icon: Settings,
                    active: url.startsWith('/settings'),
                },
            ],
        },
    ];

    const mobileNavItems = [
        { href: '/', label: 'Overview', active: url === '/' || url.startsWith('/?') },
        { href: '/servers', label: 'Servers', active: url.startsWith('/servers') },
        { href: '/vulnerabilities', label: 'CVEs', active: url.startsWith('/vulnerabilities') },
        { href: '/deploy', label: 'Deploy', active: url.startsWith('/deploy') },
        { href: '/alerts', label: 'Alerts', active: url.startsWith('/alerts') },
        { href: '/settings', label: 'Settings', active: url.startsWith('/settings') },
    ];

    const badgeClasses = (tone: NavItem['badgeTone']) => {
        if (tone === 'red') {
            return 'border-red-500/40 bg-red-500/20 text-red-300 font-semibold';
        }
        if (tone === 'amber') {
            return 'border-amber-500/35 bg-amber-500/15 text-amber-300';
        }
        return 'border-slate-800 bg-slate-900 text-slate-400';
    };

    return (
        <div className="min-h-screen bg-slate-950 text-slate-100">
            {/* Subtle top ambient DevSecOps gradient */}
            <div className="pointer-events-none fixed inset-x-0 top-0 h-64 bg-gradient-to-b from-cyan-500/8 via-slate-950/0 to-transparent" />

            <div className="relative flex min-h-screen">
                {/* Sticky Full-Height Sidebar */}
                <aside className="hidden w-[272px] shrink-0 border-r border-slate-800/80 bg-slate-950/95 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col">
                    {/* Brand Header */}
                    <div className="flex h-16 shrink-0 items-center gap-3 border-b border-slate-800/80 px-5">
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 ring-1 ring-cyan-500/40">
                            <ShieldAlert className="h-5 w-5 text-cyan-400" />
                        </div>
                        <div className="min-w-0">
                            <div className="truncate text-sm font-bold tracking-wide text-white">
                                {appName}
                            </div>
                            <div className="font-mono text-[10px] uppercase tracking-widest text-cyan-400/80">
                                CVE &amp; KEV Radar
                            </div>
                        </div>
                    </div>

                    {/* Quick Jump Trigger (Ctrl+K) */}
                    <div className="shrink-0 px-3 pt-3">
                        <button
                            type="button"
                            onClick={() => setCmdOpen(true)}
                            className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-200 cursor-pointer"
                        >
                            <span className="flex items-center gap-2">
                                <Search className="h-3.5 w-3.5 text-slate-500" />
                                Quick search...
                            </span>
                            <kbd className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                                Ctrl K
                            </kbd>
                        </button>
                    </div>

                    {/* Grouped Navigation */}
                    <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
                        {navGroups.map((group) => (
                            <div key={group.title}>
                                <div className="mb-1.5 px-3 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                                    {group.title}
                                </div>
                                <div className="space-y-0.5">
                                    {group.items.map((item) => {
                                        const Icon = item.icon;
                                        return (
                                            <Link
                                                key={item.href}
                                                href={item.href}
                                                prefetch
                                                cacheFor="30s"
                                                className={`flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                                                    item.active
                                                        ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
                                                        : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100'
                                                }`}
                                            >
                                                <span className="flex min-w-0 items-center gap-2.5">
                                                    <Icon
                                                        className={`h-4 w-4 shrink-0 ${item.iconClass ?? ''}`}
                                                    />
                                                    <span className="truncate">{item.label}</span>
                                                </span>

                                                {typeof item.badge === 'number' &&
                                                    item.badge > 0 && (
                                                        <span
                                                            className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none ${badgeClasses(item.badgeTone)}`}
                                                        >
                                                            {item.badge.toLocaleString()}
                                                        </span>
                                                    )}

                                                {item.dot && (
                                                    <span
                                                        className="h-2 w-2 shrink-0 rounded-full bg-emerald-400"
                                                        title="Offline OSV mirror ready"
                                                    />
                                                )}
                                            </Link>
                                        );
                                    })}
                                </div>
                            </div>
                        ))}
                    </nav>

                    {/* Sticky Bottom Feed Status & User Card */}
                    <div className="shrink-0 space-y-3 border-t border-slate-800/80 p-4">
                        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                            <div className="flex items-center justify-between text-xs font-medium text-slate-300">
                                <span className="flex items-center gap-2">
                                    <Activity className="h-3.5 w-3.5 text-emerald-400" />
                                    Intelligence Feeds
                                </span>
                                <span className="font-mono text-[10px] text-cyan-400">REDIS</span>
                            </div>
                            <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-400">
                                <div className="flex justify-between">
                                    <span>OSV Mirror</span>
                                    <span className="text-emerald-400">
                                        {(stats?.mirrors_ready_count ?? 0) > 0
                                            ? `${stats?.mirrors_ready_count} READY`
                                            : 'LIVE API'}
                                    </span>
                                </div>
                                <div className="flex justify-between">
                                    <span>CISA KEV</span>
                                    <span className="text-emerald-400">
                                        {stats
                                            ? stats.kev_catalog_size.toLocaleString()
                                            : 'SYNCED'}
                                    </span>
                                </div>
                                <div className="flex justify-between">
                                    <span>EPSS FIRST</span>
                                    <span className="text-cyan-400">
                                        {stats && stats.epss_scored_count > 0
                                            ? `${stats.epss_scored_count} SCORED`
                                            : 'ACTIVE'}
                                    </span>
                                </div>
                            </div>
                        </div>

                        {user && (
                            <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/50 px-3 py-2">
                                <div className="min-w-0">
                                    <div className="flex items-center gap-1.5">
                                        <span className="truncate text-xs font-medium text-slate-200">
                                            {user.name}
                                        </span>
                                        <span className="rounded bg-slate-800 px-1 py-0.5 font-mono text-[9px] uppercase text-cyan-400">
                                            {user.role || 'admin'}
                                        </span>
                                    </div>
                                    <div className="truncate font-mono text-[10px] text-slate-500">
                                        {user.email}
                                    </div>
                                </div>
                                <button
                                    type="button"
                                    onClick={handleLogout}
                                    title="Sign out"
                                    className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-rose-400 cursor-pointer"
                                >
                                    <LogOut className="h-4 w-4" />
                                </button>
                            </div>
                        )}
                    </div>
                </aside>

                {/* Main Content */}
                <div className="flex min-w-0 flex-1 flex-col">
                    {/* Mobile top header */}
                    <header className="flex h-14 items-center justify-between border-b border-slate-800/80 bg-slate-950/90 px-4 lg:hidden">
                        <Link href="/" className="flex items-center gap-2 font-bold text-white">
                            <ShieldAlert className="h-5 w-5 text-cyan-400" />
                            {appName}
                        </Link>
                        <div className="flex items-center gap-1 overflow-x-auto">
                            {mobileNavItems.map((item) => (
                                <Link
                                    key={item.href}
                                    href={item.href}
                                    prefetch
                                    cacheFor="30s"
                                    className={`whitespace-nowrap rounded-md px-2 py-1 text-xs font-medium ${
                                        item.active
                                            ? 'bg-cyan-500/15 text-cyan-300'
                                            : 'text-slate-400 hover:text-white'
                                    }`}
                                >
                                    {item.label}
                                </Link>
                            ))}
                        </div>
                    </header>

                    <main className="mx-auto w-full max-w-[1440px] flex-1 px-5 py-5 sm:px-6 sm:py-6">
                        {flash?.success && (
                            <div className="mb-5 flex items-center gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
                                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                                <span>{flash.success}</span>
                            </div>
                        )}

                        {flash?.error && (
                            <div className="mb-5 flex items-center gap-2.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
                                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                                <span>{flash.error}</span>
                            </div>
                        )}

                        {children}
                    </main>
                </div>
            </div>

            <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} />
        </div>
    );
}
