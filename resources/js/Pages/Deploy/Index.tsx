import * as React from 'react';
import { Head, router } from '@inertiajs/react';
import {
    Check,
    Copy,
    Database,
    DownloadCloud,
    FileCode2,
    Flame,
    KeyRound,
    Lock,
    RefreshCw,
    ServerCog,
    ShieldCheck,
    Terminal,
    Trash2,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { formatRelativeTime } from '@/lib/utils';

interface MirrorItem {
    id: number;
    ecosystem: string;
    status: string;
    advisories_count: number;
    affected_rows_count: number;
    last_error: string | null;
    synced_at: string | null;
}

interface DeployIndexProps {
    baseUrl: string;
    enrollmentEnabled: boolean;
    matchMode: string;
    kevStats: {
        count: number;
        last_synced_at: string | null;
    };
    epssStats: {
        scored_count: number;
        total_cves: number;
        last_synced_at: string | null;
    };
    mirrors: MirrorItem[];
    availableEcosystems: string[];
    files: {
        deployPlaybook: string;
        agentlessPlaybook: string;
        inventory: string;
        agentScript: string;
    };
}

export default function DeployIndex({
    baseUrl,
    enrollmentEnabled,
    matchMode,
    kevStats,
    epssStats,
    mirrors,
    availableEcosystems,
    files,
}: DeployIndexProps) {
    const [activeTab, setActiveTab] = React.useState<
        'deploy' | 'agentless' | 'inventory' | 'script'
    >('deploy');
    const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
    const [selectedEco, setSelectedEco] = React.useState<string>(
        availableEcosystems[0] || 'Ubuntu:22.04:LTS'
    );
    const [syncingKev, setSyncingKev] = React.useState(false);
    const [syncingEpss, setSyncingEpss] = React.useState(false);
    const [syncingEco, setSyncingEco] = React.useState<string | null>(null);
    const [syncingAllScope, setSyncingAllScope] = React.useState<'fleet' | 'all' | null>(null);

    const copyText = async (key: string, text: string) => {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 2000);
    };

    const handleSyncKev = () => {
        setSyncingKev(true);
        router.post(
            '/sync/cisa-kev',
            {},
            {
                preserveScroll: true,
                onFinish: () => setSyncingKev(false),
            }
        );
    };

    const handleSyncEpss = () => {
        setSyncingEpss(true);
        router.post(
            '/sync/epss',
            { force: true },
            {
                preserveScroll: true,
                onFinish: () => setSyncingEpss(false),
            }
        );
    };

    const handleSyncMirror = (ecosystem: string, force = false) => {
        setSyncingEco(ecosystem);
        router.post(
            '/sync/osv-mirror',
            { ecosystem, force },
            {
                preserveScroll: true,
                onFinish: () => setSyncingEco(null),
            }
        );
    };

    const handleSyncAllMirrors = (scope: 'fleet' | 'all') => {
        if (
            scope === 'all' &&
            !window.confirm(
                `Queue sync for all ${availableEcosystems.length} Linux ecosystems? This runs in the background queue and uses ~2–3 GB of PostgreSQL storage.`
            )
        ) {
            return;
        }
        setSyncingAllScope(scope);
        router.post(
            '/sync/osv-mirror/all',
            { scope },
            {
                preserveScroll: true,
                onFinish: () => setSyncingAllScope(null),
            }
        );
    };

    const handleDeleteMirror = (mirror: MirrorItem) => {
        if (
            !window.confirm(
                `Remove local offline mirror "${mirror.ecosystem}"? Scans for this distro will fall back to live OSV API until re-synced.`
            )
        ) {
            return;
        }
        router.delete(`/sync/osv-mirror/${mirror.id}`, { preserveScroll: true });
    };

    const runCommands = {
        deploy: 'ansible-playbook -i ansible/inventory.ini ansible/deploy-agent.yml',
        agentless: 'ansible-playbook -i ansible/inventory.ini ansible/agentless-scan.yml',
        vault: "ansible-vault encrypt_string 'your-enrollment-key' --name 'vpspatrol_enrollment_key'",
    };

    const tabMeta = {
        deploy: {
            filename: 'ansible/deploy-agent.yml',
            description:
                'Mode 1 (Direkomendasikan): Deploy agent bash ringan (0 MB RAM idle) + auto-enrollment + cron jitter menit acak per host.',
            content: files.deployPlaybook,
            command: runCommands.deploy,
        },
        agentless: {
            filename: 'ansible/agentless-scan.yml',
            description:
                'Mode 2 (Pure Agentless): Mengumpulkan paket lewat SSH menggunakan ansible.builtin.package_facts. 0 file tertinggal di VPS target.',
            content: files.agentlessPlaybook,
            command: runCommands.agentless,
        },
        inventory: {
            filename: 'ansible/inventory.ini',
            description:
                'Template inventory host multi-VPS. Simpan vpspatrol_enrollment_key di Ansible Vault untuk produksi.',
            content: files.inventory,
            command: runCommands.vault,
        },
        script: {
            filename: 'ansible/files/vpspatrol-agent.sh',
            description:
                'Script agent global lintas distro (dpkg / rpm / apk) dengan auto-enrollment otomatis saat /etc/vpspatrol/token belum ada.',
            content: files.agentScript,
            command: null,
        },
    }[activeTab];

    return (
        <AppLayout>
            <Head title="Fleet Deploy (Ansible)" />

            <div className="space-y-6">
                {/* Header */}
                <div>
                    <h1 className="text-2xl font-bold tracking-tight text-white">
                        Fleet Deployment &amp; Ansible Playbooks
                    </h1>
                    <p className="mt-1 text-sm text-slate-400">
                        Deploy agent ringan ke puluhan hingga ribuan VPS Linux secara otomatis
                        dengan Auto-Enrollment, atau jalankan scan agentless lewat SSH.
                    </p>
                </div>

                {/* Status Strip */}
                <div className="grid gap-4 md:grid-cols-3">
                    <Card>
                        <CardHeader className="pb-2">
                            <CardTitle className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
                                <span>Auto-Enrollment API</span>
                                <KeyRound className="h-4 w-4 text-cyan-400" />
                            </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-1.5">
                            <div className="flex items-center gap-2">
                                <Badge variant={enrollmentEnabled ? 'online' : 'medium'}>
                                    {enrollmentEnabled ? 'Enabled' : 'Not Configured'}
                                </Badge>
                                <code className="font-mono text-xs text-slate-300">
                                    POST /api/v1/enroll
                                </code>
                            </div>
                            <p className="text-xs text-slate-400">
                                {enrollmentEnabled
                                    ? 'VPSPATROL_ENROLLMENT_KEY aktif. Server baru otomatis terdaftar.'
                                    : 'Isi VPSPATROL_ENROLLMENT_KEY di .env untuk mengaktifkan.'}
                            </p>
                        </CardContent>
                    </Card>

                    <Card>
                        <CardHeader className="pb-2">
                            <CardTitle className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
                                <span>CVE Match Engine</span>
                                <Database className="h-4 w-4 text-emerald-400" />
                            </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-1.5">
                            <div className="flex items-center gap-2">
                                <Badge variant="clean" className="font-mono">
                                    {matchMode}
                                </Badge>
                                <span className="font-mono text-xs text-slate-300">
                                    {mirrors.filter((m) => m.status === 'ready').length} mirror
                                    ready
                                </span>
                            </div>
                            <p className="text-xs text-slate-400">
                                Ekosistem yang sudah di-sync dicocokkan 100% offline di PostgreSQL.
                            </p>
                        </CardContent>
                    </Card>

                    <Card>
                        <CardHeader className="pb-2">
                            <CardTitle className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
                                <span>Target Endpoint</span>
                                <ServerCog className="h-4 w-4 text-sky-400" />
                            </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-1.5">
                            <code className="block truncate rounded bg-slate-950 px-2 py-1 font-mono text-xs text-cyan-300">
                                {baseUrl}/api/v1/ingest
                            </code>
                            <p className="text-xs text-slate-400">
                                Mendukung Ubuntu, Debian, Alpine, Rocky, Alma, RHEL, SUSE, openSUSE,
                                Azure Linux.
                            </p>
                        </CardContent>
                    </Card>
                </div>

                {/* Quick Steps */}
                <Card>
                    <CardHeader className="pb-3">
                        <CardTitle className="flex items-center gap-2">
                            <ShieldCheck className="h-4 w-4 text-cyan-400" />
                            Langkah Cepat Deploy dengan Ansible
                        </CardTitle>
                    </CardHeader>
                    <CardContent>
                        <ol className="grid gap-3 text-xs text-slate-300 md:grid-cols-3">
                            <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                                <div className="font-mono text-[11px] font-semibold text-cyan-400">
                                    01. SIAPKAN ENROLLMENT KEY
                                </div>
                                <p className="mt-1.5 leading-relaxed text-slate-400">
                                    Pastikan <code className="text-slate-200">VPSPATROL_ENROLLMENT_KEY</code>{' '}
                                    terisi di <code className="text-slate-200">.env</code> server
                                    VPSPatrol, lalu enkripsi key tersebut di Ansible Vault.
                                </p>
                            </li>
                            <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                                <div className="font-mono text-[11px] font-semibold text-cyan-400">
                                    02. SESUAIKAN INVENTORY
                                </div>
                                <p className="mt-1.5 leading-relaxed text-slate-400">
                                    Salin <code className="text-slate-200">ansible/inventory.example.ini</code>{' '}
                                    menjadi <code className="text-slate-200">ansible/inventory.ini</code>{' '}
                                    dan masukkan daftar IP/host VPS Anda.
                                </p>
                            </li>
                            <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
                                <div className="font-mono text-[11px] font-semibold text-cyan-400">
                                    03. JALANKAN PLAYBOOK
                                </div>
                                <p className="mt-1.5 leading-relaxed text-slate-400">
                                    Jalankan <code className="text-slate-200">deploy-agent.yml</code>{' '}
                                    (push agent + cron jitter) atau{' '}
                                    <code className="text-slate-200">agentless-scan.yml</code> (0
                                    file di VPS).
                                </p>
                            </li>
                        </ol>
                    </CardContent>
                </Card>

                {/* Playbook & Script Viewer */}
                <Card>
                    <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                        <div>
                            <CardTitle className="flex items-center gap-2">
                                <FileCode2 className="h-4 w-4 text-cyan-400" />
                                {tabMeta.filename}
                            </CardTitle>
                            <CardDescription className="mt-1">{tabMeta.description}</CardDescription>
                        </div>

                        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
                            {(
                                [
                                    ['deploy', 'deploy-agent.yml'],
                                    ['agentless', 'agentless-scan.yml'],
                                    ['inventory', 'inventory.ini'],
                                    ['script', 'vpspatrol-agent.sh'],
                                ] as const
                            ).map(([key, label]) => (
                                <button
                                    key={key}
                                    type="button"
                                    onClick={() => setActiveTab(key)}
                                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                        activeTab === key
                                            ? 'bg-cyan-500/20 text-cyan-300'
                                            : 'text-slate-400 hover:text-slate-200'
                                    }`}
                                >
                                    {label}
                                </button>
                            ))}
                        </div>
                    </CardHeader>

                    <CardContent className="space-y-4 pt-5">
                        {tabMeta.command && (
                            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5">
                                <div className="flex min-w-0 items-center gap-2 font-mono text-xs text-cyan-300">
                                    <Terminal className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                                    <code className="truncate">{tabMeta.command}</code>
                                </div>
                                <Button
                                    size="sm"
                                    variant="secondary"
                                    onClick={() => copyText(`cmd-${activeTab}`, tabMeta.command!)}
                                >
                                    {copiedKey === `cmd-${activeTab}` ? (
                                        <>
                                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                                            Copied
                                        </>
                                    ) : (
                                        <>
                                            <Copy className="h-3.5 w-3.5" />
                                            Copy Command
                                        </>
                                    )}
                                </Button>
                            </div>
                        )}

                        <div className="relative">
                            <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
                                <span className="inline-flex items-center gap-1.5">
                                    <Lock className="h-3.5 w-3.5 text-slate-500" />
                                    File sumber langsung dari repositori proyek
                                </span>
                                <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => copyText(`file-${activeTab}`, tabMeta.content)}
                                >
                                    {copiedKey === `file-${activeTab}` ? (
                                        <>
                                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                                            Copied File
                                        </>
                                    ) : (
                                        <>
                                            <Copy className="h-3.5 w-3.5" />
                                            Copy File
                                        </>
                                    )}
                                </Button>
                            </div>

                            <pre className="max-h-[460px] overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-200">
                                <code>{tabMeta.content}</code>
                            </pre>
                        </div>
                    </CardContent>
                </Card>

                {/* Local OSV Mirror & CISA KEV Sync Manager */}
                <div id="mirrors" className="scroll-mt-6 space-y-4">
                    <Card>
                        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <div>
                                <CardTitle className="flex items-center gap-2">
                                    <Flame className="h-4 w-4 text-red-400" />
                                    CISA KEV Local Catalog Sync
                                </CardTitle>
                                <CardDescription className="mt-1">
                                    <span className="font-mono text-slate-200">
                                        {kevStats.count.toLocaleString()}
                                    </span>{' '}
                                    entri Known Exploited Vulnerabilities tersimpan lokal (auto-sync
                                    setiap 6 jam • terakhir:{' '}
                                    {formatRelativeTime(kevStats.last_synced_at)}).
                                </CardDescription>
                            </div>
                            <Button
                                size="sm"
                                variant="secondary"
                                onClick={handleSyncKev}
                                disabled={syncingKev}
                            >
                                <RefreshCw
                                    className={`h-3.5 w-3.5 ${syncingKev ? 'animate-spin' : ''}`}
                                />
                                {syncingKev ? 'Queueing...' : 'Sync CISA KEV Now'}
                            </Button>
                        </CardHeader>
                    </Card>

                    <Card>
                        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <div>
                                <CardTitle className="flex items-center gap-2">
                                    <ShieldCheck className="h-4 w-4 text-cyan-400" />
                                    FIRST.org EPSS Exploit Prediction Sync
                                </CardTitle>
                                <CardDescription className="mt-1">
                                    <span className="font-mono text-slate-200">
                                        {epssStats.scored_count.toLocaleString()} /{' '}
                                        {epssStats.total_cves.toLocaleString()}
                                    </span>{' '}
                                    CVE lokal telah memiliki skor probabilitas eksploitasi 30 hari
                                    (auto-sync harian 03:30 • terakhir:{' '}
                                    {formatRelativeTime(epssStats.last_synced_at)}).
                                </CardDescription>
                            </div>
                            <Button
                                size="sm"
                                variant="secondary"
                                onClick={handleSyncEpss}
                                disabled={syncingEpss}
                            >
                                <RefreshCw
                                    className={`h-3.5 w-3.5 ${syncingEpss ? 'animate-spin' : ''}`}
                                />
                                {syncingEpss ? 'Queueing...' : 'Sync EPSS Scores'}
                            </Button>
                        </CardHeader>
                    </Card>

                    <Card>
                        <CardHeader className="flex flex-col gap-4 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                            <div>
                                <CardTitle className="flex items-center gap-2">
                                    <Database className="h-4 w-4 text-emerald-400" />
                                    Local OSV Offline Mirrors
                                </CardTitle>
                                <CardDescription className="mt-1">
                                    Sinkronkan arsip OSV.dev ke PostgreSQL lokal untuk pencocokan
                                    CVE 100% offline (0 external API calls, auto-sync 2x sehari).
                                </CardDescription>
                            </div>

                            <div className="flex flex-wrap items-center gap-2">
                                <select
                                    value={selectedEco}
                                    onChange={(e) => setSelectedEco(e.target.value)}
                                    className="h-9 rounded-lg border border-slate-700/90 bg-slate-950/90 px-3 font-mono text-xs text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
                                >
                                    {availableEcosystems.map((eco) => (
                                        <option key={eco} value={eco}>
                                            {eco}
                                        </option>
                                    ))}
                                </select>
                                <Button
                                    size="sm"
                                    onClick={() => handleSyncMirror(selectedEco, false)}
                                    disabled={syncingEco !== null || syncingAllScope !== null}
                                >
                                    <DownloadCloud className="h-3.5 w-3.5" />
                                    {syncingEco === selectedEco
                                        ? 'Queueing...'
                                        : 'Sync Ecosystem'}
                                </Button>
                                <Button
                                    size="sm"
                                    variant="secondary"
                                    onClick={() => handleSyncAllMirrors('fleet')}
                                    disabled={syncingEco !== null || syncingAllScope !== null}
                                    title="Sync only ecosystems used by your registered servers"
                                >
                                    <RefreshCw
                                        className={`h-3.5 w-3.5 ${syncingAllScope === 'fleet' ? 'animate-spin' : ''}`}
                                    />
                                    Sync Fleet
                                </Button>
                                <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => handleSyncAllMirrors('all')}
                                    disabled={syncingEco !== null || syncingAllScope !== null}
                                    title="Queue all supported Linux ecosystems in background"
                                >
                                    <Database className="h-3.5 w-3.5" />
                                    Sync All ({availableEcosystems.length})
                                </Button>
                            </div>
                        </CardHeader>

                        <div className="overflow-x-auto">
                            <table className="w-full text-left text-sm">
                                <thead>
                                    <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                        <th className="px-5 py-3 font-medium">Ecosystem</th>
                                        <th className="px-5 py-3 font-medium">Status</th>
                                        <th className="px-5 py-3 font-medium">Advisories</th>
                                        <th className="px-5 py-3 font-medium">Package Rules</th>
                                        <th className="px-5 py-3 font-medium">Last Synced</th>
                                        <th className="px-5 py-3 text-right font-medium">
                                            Actions
                                        </th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
                                    {mirrors.length === 0 ? (
                                        <tr>
                                            <td
                                                colSpan={6}
                                                className="px-5 py-8 text-center font-sans text-sm text-slate-400"
                                            >
                                                Belum ada ekosistem yang disinkronkan ke mirror
                                                lokal. Pilih distro di kanan atas lalu klik Sync
                                                Ecosystem.
                                            </td>
                                        </tr>
                                    ) : (
                                        mirrors.map((m) => (
                                            <tr
                                                key={m.id}
                                                className="hover:bg-slate-800/40"
                                            >
                                                <td className="px-5 py-3 text-slate-100">
                                                    <div>{m.ecosystem}</div>
                                                    {m.last_error && (
                                                        <div className="mt-1 font-sans text-[11px] text-rose-400">
                                                            {m.last_error}
                                                        </div>
                                                    )}
                                                </td>
                                                <td className="px-5 py-3">
                                                    <Badge
                                                        variant={
                                                            m.status === 'ready'
                                                                ? 'online'
                                                                : m.status === 'failed'
                                                                  ? 'critical'
                                                                  : 'medium'
                                                        }
                                                    >
                                                        {m.status}
                                                    </Badge>
                                                </td>
                                                <td className="px-5 py-3 text-slate-300">
                                                    {m.advisories_count.toLocaleString()}
                                                </td>
                                                <td className="px-5 py-3 text-slate-300">
                                                    {m.affected_rows_count.toLocaleString()}
                                                </td>
                                                <td className="px-5 py-3 text-slate-400">
                                                    {formatRelativeTime(m.synced_at)}
                                                </td>
                                                <td className="px-5 py-3 text-right">
                                                    <div className="inline-flex items-center gap-1">
                                                        <Button
                                                            size="sm"
                                                            variant="ghost"
                                                            onClick={() =>
                                                                handleSyncMirror(m.ecosystem, true)
                                                            }
                                                            disabled={syncingEco === m.ecosystem}
                                                            title="Force re-sync ignoring ETag"
                                                        >
                                                            <RefreshCw
                                                                className={`h-3.5 w-3.5 ${
                                                                    syncingEco === m.ecosystem
                                                                        ? 'animate-spin'
                                                                        : ''
                                                                }`}
                                                            />
                                                            Re-sync
                                                        </Button>
                                                        <Button
                                                            size="icon"
                                                            variant="ghost"
                                                            className="h-8 w-8 text-slate-400 hover:text-rose-400"
                                                            onClick={() => handleDeleteMirror(m)}
                                                            title="Delete mirror to free storage"
                                                        >
                                                            <Trash2 className="h-3.5 w-3.5" />
                                                        </Button>
                                                    </div>
                                                </td>
                                            </tr>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </Card>
                </div>
            </div>
        </AppLayout>
    );
}
