# VPSPatrol

Self-hosted Linux CVE monitoring and vulnerability matching for multi-VPS fleets.

VPSPatrol collects installed package lists (`dpkg`, `rpm`, `apk`) and basic security hygiene checks (kernel reboot status, firewall state, SSH root login) from your Linux servers using a small cron-based bash script or agentless Ansible playbooks. It matches packages locally against an offline OSV.dev mirror in PostgreSQL, cross-checks CISA KEV and FIRST.org EPSS scores, and sends digest alerts to Telegram, Discord, or webhooks.

> Looking for a managed version? A hosted cloud edition is in development at [vpspatrol.com](https://vpspatrol.com).

## Screenshots

### Fleet Security Overview & Cyber Risk Index
![Fleet Security Overview](docs/screenshots/dashboard.jpg)

### Global CVE Explorer (Blast Radius & EPSS Prioritization)
![Global CVE Explorer](docs/screenshots/cve-explorer.jpg)

### Server Detail, Security Hygiene & Auto-Remediation
![Server Detail](docs/screenshots/server-detail.jpg)

## What it does

- **Zero-daemon collection**: No background service eating RAM on your VPS nodes. Runs via cron (`vpspatrol-agent.sh`) or agentless over SSH with Ansible (`ansible/agentless-scan.yml`). Read-only on target hosts.
- **Offline-first CVE matching**: Sync OSV.dev archives for your Linux distros into local PostgreSQL so scans run in milliseconds without hitting external rate limits. Supports Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, RHEL, SUSE, openSUSE, Azure Linux, Mageia, Wolfi, and Chainguard.
- **Prioritization that makes sense**: Combines CVSS scores (OSV / NVD 2.0 / CVE.org), CISA KEV active exploitation status, FIRST.org EPSS 30-day exploit probability, and SLA overdue badges.
- **Operational workflow**: Global CVE Explorer (blast radius across servers), risk triage (`Open`, `In Progress`, `Accepted Risk` with snooze expiry, `False Positive`), server environments/tags, auto-remediation commands (`apt`/`dnf`/`zypper`/`apk`/Ansible), scan history (new vs. resolved CVEs), and an immutable audit log.
- **Exports & integrations**: CycloneDX 1.5 JSON SBOM per server, CSV/PDF executive reports, scoped Telegram/Discord/Webhook alerts, and a read-only JSON API (`/api/v1/summary`, `/api/v1/servers`, `/api/v1/vulnerabilities`, `/api/v1/health`).

## Requirements

- A Linux VPS (or local machine) with **Docker** and **Docker Compose v2**
- **Node.js 20+** (only needed once to build frontend assets, or build inside a Node container)
- **RAM**: 1–2 GB minimum (2 GB+ recommended if mirroring large Ubuntu/Debian OSV archives)
- **Disk**: ~200 MB–1 GB per synced Linux distro mirror in PostgreSQL

## Quick Start (Local / Self-Hosted with Docker)

### 1. Clone and configure environment

```bash
git clone https://github.com/infranestid/vpspatrol.git
cd vpspatrol
cp .env.example .env
```

Edit `.env` and set at least:
- `APP_URL` — the URL where you will access VPSPatrol (e.g. `http://localhost:8000` or `https://vpspatrol.yourdomain.com`)
- `DB_PASSWORD` — use a strong random password (make sure it matches `POSTGRES_PASSWORD` in your Compose file)
- `VPSPATROL_ENROLLMENT_KEY` — any random 32+ character string if you plan to use Ansible auto-enrollment

### 2. Build frontend assets

```bash
npm ci
npm run build
```

### 3. Build containers and install PHP dependencies

```bash
docker compose build
docker compose run --rm app composer install --no-interaction --prefer-dist --optimize-autoloader
```

### 4. Initialize database and start services

```bash
docker compose up -d
docker compose exec app php artisan key:generate
docker compose exec app php artisan migrate --force
```

### 5. Sync initial vulnerability feeds

Pull the CISA KEV catalog (takes a few seconds) and optionally mirror the OS ecosystems your fleet uses:

```bash
docker compose exec app php artisan app:sync-cisa-kev

# Optional: sync offline OSV mirrors (you can also do this from the web UI under Feeds & OSV Mirrors)
docker compose exec app php artisan app:sync-osv-mirror Ubuntu:22.04:LTS
docker compose exec app php artisan app:sync-osv-mirror Alpine:v3.19
```

### 6. Create your admin account

Open `http://localhost:8000` in your browser. On first run, VPSPatrol redirects to `/setup` to create the initial admin user. Once that account exists, `/setup` is automatically locked and additional users (Admin or Read-Only Viewer) can be managed from **Settings & Team**.

## Production Deployment (HTTPS with Caddy)

For a public or internal server with automatic Let's Encrypt TLS, use `docker-compose.prod.yml` and `Caddyfile.example`:

```bash
cp Caddyfile.example Caddyfile
```

1. Edit `Caddyfile` and replace `vpspatrol.yourdomain.com` with your actual domain (point an A/AAAA DNS record to your server first).
2. Update `.env`:
   ```env
   APP_ENV=production
   APP_DEBUG=false
   APP_URL=https://vpspatrol.yourdomain.com
   ```
3. Start the production stack:
   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   docker compose -f docker-compose.prod.yml exec app php artisan migrate --force
   docker compose -f docker-compose.prod.yml exec app php artisan app:sync-cisa-kev
   ```

The `scheduler` container automatically handles recurring jobs:
- CISA KEV sync: every 6 hours
- Local OSV mirror refresh: twice daily (02:00 & 14:00, ETag-aware)
- EPSS score refresh: daily at 03:30
- Offline server detection: every 5 minutes
- Cyber Risk Index snapshot: daily at 23:55

## Adding Servers

You have two options:

1. **Single VPS (manual)**: Go to **Servers → Register Server**, copy the generated one-line bash script from the **Agent Script & Token** tab, and run it on your Linux VPS. Add the cron line to check in every 6 hours.
2. **Multiple VPS nodes (Ansible)**: Copy `ansible/inventory.example.ini` to `ansible/inventory.ini`, add your hosts and enrollment key, then run either:
   ```bash
   # Push lightweight cron agent with randomized minute jitter
   ansible-playbook -i ansible/inventory.ini ansible/deploy-agent.yml

   # Or scan completely agentless over SSH (leaves 0 files on target hosts)
   ansible-playbook -i ansible/inventory.ini ansible/agentless-scan.yml
   ```

## Read-Only API & Health Check

- `GET /api/v1/health` — public health check returning PostgreSQL, Redis, and OSV mirror status (`200` / `503`).
- `GET /api/v1/summary`, `/api/v1/servers`, `/api/v1/vulnerabilities` — authenticated with a Personal API Token generated under **Settings & Team → Read-Only Integration API Tokens**.

```bash
curl -H "Authorization: Bearer YOUR_READ_TOKEN" https://vpspatrol.yourdomain.com/api/v1/summary
```

## Updating

```bash
git pull
npm ci && npm run build
docker compose build --pull
docker compose run --rm app composer install --no-interaction --prefer-dist --optimize-autoloader
docker compose up -d
docker compose exec app php artisan migrate --force
```

Your PostgreSQL and Redis data live in named Docker volumes and are preserved across updates. Do not run `docker compose down -v` unless you want to wipe the database.

## Running Tests

Tests run against an in-memory SQLite database (with a safety guard in `tests/TestCase.php` that refuses to run if Laravel is pointing at PostgreSQL):

```bash
docker compose exec app php artisan config:clear
docker compose exec app php artisan test
```

## Tech Stack

- **Backend**: PHP 8.4, Laravel 13, Sanctum, PostgreSQL 16, Redis 7
- **Frontend**: Inertia.js v2, React 19, TypeScript, Tailwind CSS v4, Vite 6
- **CI**: GitHub Actions (PHPUnit, Vite/TypeScript build, Trivy filesystem & Docker image scan)

## License

MIT — see [LICENSE](LICENSE).
