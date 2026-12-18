export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface FlashMessages {
    success?: string | null;
    error?: string | null;
    generatedToken?: string | null;
    generatedServerId?: number | null;
    generatedApiToken?: string | null;
}

export interface AuthUser {
    id: number;
    name: string;
    email: string;
    role?: 'admin' | 'viewer' | string;
    is_admin?: boolean;
}

export interface SidebarStats {
    servers_count: number;
    active_cves: number;
    kev_findings: number;
    accepted_risk_count: number;
    kev_catalog_size: number;
    epss_scored_count: number;
    mirrors_ready_count: number;
}

export interface SharedPageProps {
    appName: string;
    edition?: 'selfhost' | 'cloud' | string;
    auth?: {
        user: AuthUser | null;
    };
    sidebarStats?: SidebarStats | null;
    flash: FlashMessages;
    [key: string]: unknown;
}

export interface DashboardKpis {
    total_servers: number;
    online_servers: number;
    active_cves: number;
    critical_servers: number;
    kev_findings: number;
    kev_catalog_size: number;
}

export type ServerEnvironment = 'production' | 'staging' | 'development' | 'testing' | string;

export interface ServerSummary {
    id: number;
    uuid: string;
    name: string;
    environment?: ServerEnvironment;
    tags?: string[];
    hostname: string | null;
    ip_address: string | null;
    os_distro: string | null;
    os_version: string | null;
    kernel_version: string | null;
    package_manager?: string | null;
    status: 'pending' | 'online' | 'offline' | string;
    is_online: boolean;
    is_vulnerable: boolean;
    scan_status: 'idle' | 'queued' | 'scanning' | 'completed' | 'failed' | string;
    last_seen_at: string | null;
    last_scanned_at?: string | null;
    packages_count: number;
    critical_count: number;
    high_count: number;
    medium_count: number;
    low_count: number;
    kev_count: number;
    reboot_required?: boolean;
    firewall_active?: boolean | null;
    ssh_root_login?: string | null;
    total_vulns?: number;
    tokens_count?: number;
}

export interface ServerDetail extends ServerSummary {
    architecture: string | null;
    ecosystem: string | null;
    last_scan_error: string | null;
    has_active_token: boolean;
    security_hygiene?: {
        firewall_tool?: string | null;
        ssh_password_auth?: string | null;
        checked_at?: string | null;
    } | null;
}

export interface VulnerabilityReference {
    type?: string;
    url: string;
}

export type TriageStatus =
    | 'open'
    | 'in_progress'
    | 'accepted_risk'
    | 'false_positive'
    | 'ignored'
    | 'fixed'
    | string;

export interface VulnerabilityItem {
    id: number;
    cve_id: string;
    osv_id: string | null;
    summary: string | null;
    description: string | null;
    severity: SeverityLevel;
    cvss_score: number | null;
    cvss_vector: string | null;
    epss_score?: number | null;
    epss_percentile?: number | null;
    is_kev: boolean;
    kev_due_date: string | null;
    kev_ransomware_use: string | null;
    package_name: string;
    installed_version: string;
    fixed_version: string | null;
    status: TriageStatus;
    triage_note?: string | null;
    triage_expires_at?: string | null;
    triaged_by_name?: string | null;
    triaged_at?: string | null;
    is_snooze_expired?: boolean;
    is_suppressed?: boolean;
    detected_at: string | null;
    references: VulnerabilityReference[];
}

export interface GlobalCveFinding {
    id: number;
    server_id: number;
    server_name: string;
    hostname: string | null;
    os_distro: string | null;
    os_version: string | null;
    package_name: string;
    installed_version: string;
    fixed_version: string | null;
    status: TriageStatus;
    triage_note: string | null;
    triage_expires_at: string | null;
    triaged_by_name: string | null;
    triaged_at: string | null;
    is_snooze_expired: boolean;
    is_suppressed: boolean;
    detected_at: string | null;
}

export interface GlobalCveGroup {
    cve_db_id: number;
    cve_id: string;
    osv_id: string | null;
    summary: string | null;
    description: string | null;
    severity: SeverityLevel;
    cvss_score: number | null;
    epss_score?: number | null;
    epss_percentile?: number | null;
    is_kev: boolean;
    kev_due_date: string | null;
    kev_ransomware_use: string | null;
    affected_servers_count: number;
    findings_count: number;
    open_count: number;
    in_progress_count: number;
    suppressed_count: number;
    packages: string[];
    findings: GlobalCveFinding[];
}

export interface VulnerabilityExplorerSummary {
    unique_active_cves: number;
    total_active_findings: number;
    kev_cves: number;
    suppressed_findings: number;
    affected_servers: number;
}

export interface PackageItem {
    id: number;
    name: string;
    version: string;
    architecture: string | null;
    ecosystem: string | null;
    source_package: string | null;
}

export interface ServerScanItem {
    id: number;
    status: 'completed' | 'failed' | string;
    match_mode: string | null;
    packages_count: number;
    total_active_vulns: number;
    new_cves_count: number;
    resolved_cves_count: number;
    kev_count: number;
    critical_count: number;
    high_count: number;
    medium_count: number;
    low_count: number;
    duration_ms: number | null;
    error_message: string | null;
    completed_at: string | null;
}

export interface AgentScriptPayload {
    endpoint: string;
    script: string;
    cron: string;
    installCommand: string;
}

export interface RemediationPayload {
    package_manager: 'apt' | 'dnf' | 'zypper' | 'apk' | string;
    all_packages: string[];
    urgent_packages: string[];
    unfixed_packages: string[];
    commands: {
        all: {
            bash: string | null;
            ansible: string | null;
        };
        urgent: {
            bash: string | null;
            ansible: string | null;
        };
    };
}

export interface RiskSubindexItem {
    key: 'exposure' | 'exploitability' | 'hygiene';
    label: string;
    weight: number;
    score: number;
    level: 'Low' | 'Medium' | 'High' | string;
    description: string;
}

export interface RiskHistoryPoint {
    date: string;
    label: string;
    overall: number;
    exposure: number;
    exploitability: number;
    hygiene: number;
}

export interface CyberRiskIndexPayload {
    current: {
        overall_score: number;
        level: 'Low' | 'Medium' | 'High' | string;
        total_servers: number;
        vulnerable_servers: number;
        open_cves: number;
        kev_findings: number;
        subindexes: {
            exposure: RiskSubindexItem;
            exploitability: RiskSubindexItem;
            hygiene: RiskSubindexItem;
        };
    };
    history: RiskHistoryPoint[];
}
