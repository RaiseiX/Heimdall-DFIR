# Heimdall DFIR

Self-hosted case management, evidence review and threat-hunting for DFIR teams.

[Français](README.fr.md) · [Roadmap](ROADMAP.md) · [Discord](https://discord.gg/sx7DnNYMNF)

Version 0.10.0 · [Changelog](CHANGELOG.md)

![Heimdall DFIR dashboard](shots/dashboard.webp)

Heimdall brings imported evidence, timelines, detections, investigation notes and reports into one web interface. It is intended for labs, internal SOCs and incident-response teams that want to keep case data on infrastructure they control.

The project is under active development. Use test evidence first and review the deployment and evidence-handling model before relying on it for a live investigation.

## What is available today

| Area | What Heimdall provides |
| --- | --- |
| Investigations | Cases, assignees, structured notes, findings, DFIQ question sets, Kanban workflow and reports |
| Evidence ingestion | KAPE, Magnet RESPONSE, Velociraptor and CyLR collections; CatScale data; CSV imports; regular and chunked uploads |
| Timeline work | Case-scoped timeline, full-text search, field filters, grouping, saved searches, context view, comparison and CSV export |
| Detection | YARA and Sigma hunting, YAML threat rules, Hayabusa results, IOC correlation, triage scores and automated post-ingestion hunts |
| Network and memory | PCAP-derived connections, network and lateral-movement views, beaconing indicators, VolWeb and Volatility 3 |
| Analyst workflow | Timeline bookmarks, shared case chat, real-time updates, investigation status, collaborative report drafts and audit trails |
| Threat intelligence | TAXII/STIX feeds, MISP pull, cross-case IOCs and optional VirusTotal, AbuseIPDB and HIBP enrichment |
| Operations | User and session management, security and retention settings, health views, backups and access logs |
| Local model support | Ollama-backed chat and report assistance. Prompts stay on the configured Ollama service; results still require analyst review |

Heimdall analyses evidence that has already been collected. It is not an endpoint collection platform, a SIEM, or a substitute for validated forensic procedure. The [roadmap](ROADMAP.md) describes the project boundary and the work still ahead.

## Architecture

```text
Browser
  |
  v
Traefik :80/:443
  |
  +-- React frontend :3000
  |
  +-- Node.js API :4000
        |
        +-- PostgreSQL        cases, users, evidence metadata, audit data
        +-- Elasticsearch     timeline search
        +-- Redis / BullMQ    queues, cache and real-time coordination
        +-- ClamAV            upload scanning
        +-- MinIO / VolWeb    memory evidence and Volatility 3
        +-- Ollama            local model inference
```

The complete service definition lives in [docker-compose.yml](docker-compose.yml). Uploaded evidence and application state are stored in Docker volumes; PostgreSQL remains the source of truth for case and workflow data.

## Quick start

### Requirements

- Docker Engine 24 or later with Docker Compose v2
- `openssl` on Linux
- at least 16 GB of RAM for the complete stack; memory analysis and larger Ollama models need more
- enough free storage for Docker images, indexes and evidence; 50 GB is a practical starting point for a lab

### Before the first start

On a fresh installation, prepare `.env` before running the bootstrap. Set unique passwords for both `ADMIN_DEFAULT_PASSWORD` and `ANALYST_DEFAULT_PASSWORD`, even if the example already contains a value. Replace every `CHANGEME` secret and configure the deployment values described below. `openssl rand -hex 64` can generate a signing key; use separate values and respect each service's credential requirements.

When `.env` already exists, the bootstrap preserves it and does not generate the full set of infrastructure secrets. Configure `DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, `VOLWEB_DJANGO_SECRET`, `VOLWEB_PASSWORD`, `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD` yourself. `AUDIT_HMAC_KEY` is also required: `start.sh` and `start.ps1` generate it and Compose passes it to the backend.

Do not overwrite an existing deployment's `.env` or rotate database credentials through this first-install procedure.

### Linux

```bash
git clone https://github.com/RaiseiX/Heimdall-DFIR.git
cd Heimdall-DFIR
cp .env.example .env
```

Edit `.env` and complete the configuration above, then start the stack:

```bash
bash start.sh
```

### macOS

The current bootstrap is not a supported native macOS installation path: it uses GNU `sed -i` syntax and Linux-specific host checks. Use a Linux host or Linux VM for these instructions. Docker Desktop alone does not make the host script portable; macOS support needs a separate validation pass.

### Windows PowerShell

```powershell
git clone https://github.com/RaiseiX/Heimdall-DFIR.git
cd Heimdall-DFIR
Copy-Item .env.example .env
```

Edit `.env` and complete the configuration above, then run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\start.ps1
```

The bootstrap builds the images, starts the services and applies the database migrations. If `.env` is absent, it creates one from [.env.example](.env.example) and generates some infrastructure secrets, but it does not generate unique passwords for both application accounts. Follow the preparation steps above instead.

After the first start:

1. Open `https://localhost`. A local installation uses a self-signed certificate, so the browser will display a warning.
2. Sign in as `admin` or `analyst`. Their initial passwords come from `ADMIN_DEFAULT_PASSWORD` and `ANALYST_DEFAULT_PASSWORD`.
3. Change both application passwords before making Heimdall reachable from another machine.

The account variables are only read when the database is created. Editing them later does not rotate an existing account password; use the user settings in Heimdall instead.

### Local endpoints

| Service | Address |
| --- | --- |
| Heimdall | `https://localhost` |
| API health | `https://localhost/api/health` |
| VolWeb | `http://localhost:8888` |
| MinIO console | `http://localhost:9001` |

For a public hostname, set `DOMAIN`, `ACME_EMAIL` and `ALLOWED_ORIGINS` before starting the stack, then review the Traefik router and certificate-resolver settings for that domain. Do not rely on the local self-signed configuration for a public deployment.

## Configuration

The main settings live in `.env`.

| Variable | Purpose |
| --- | --- |
| `DOMAIN`, `ACME_EMAIL` | External hostname and Let's Encrypt registration address |
| `DB_PASSWORD`, `REDIS_PASSWORD` | PostgreSQL and Redis credentials |
| `JWT_SECRET` | Session signing; the audit key currently derives from it in the default Compose stack |
| `REPORT_SIGNING_KEY` | Optional. Ed25519 key that signs report packages, 64 hexadecimal characters. Without it no package can be prepared and no report can be marked as delivered |
| `ADMIN_DEFAULT_PASSWORD`, `ANALYST_DEFAULT_PASSWORD` | Initial accounts on a fresh database |
| `ALLOWED_ORIGINS` | CORS allow-list |
| `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` | MinIO credentials used by VolWeb |
| `VOLWEB_*` | VolWeb connection and public URL |
| `GITHUB_TOKEN` | Optional token for public rule imports |
| `OLLAMA_URL` | Ollama service used by the assistant |
| `DOCKER_GID` | Host Docker group used by the operations view on Linux |

Do not commit `.env`. Keep a protected copy if you need to restore the deployment: it contains the credentials required to read or operate several services.

## Routine operations

```bash
docker compose ps
docker compose logs -f backend
docker compose logs -f worker
docker compose logs -f traefik
docker compose restart backend worker
bash db/migrate.sh
```

`docker compose down -v` deletes the persistent volumes for the stack. On a non-disposable installation, take a tested backup before removing volumes or changing the storage layout.

## Backups

**Backups are not enabled by default.** Until you enable them, a disk failure loses the evidence and the database. The dashboard shows administrators a warning, `GET /api/health` reports `"backups": "disabled"`, and `start.sh` and `update.sh` remind you at the end of each run.

`backup.sh` uses [restic](https://restic.net/) in a container. It backs up the PostgreSQL database, the evidence, collection, VolWeb and MinIO volumes, and `.env`. Backups are encrypted, and deduplicated from one run to the next. Measured on a lab installation, 37 GiB of data took 5.4 GiB in the repository, and a daily run added a few megabytes.

### Guided setup

`start.sh` offers to enable backups at the end of the installation. The default answer is no. You can also start it at any time:

```bash
bash backup.sh setup
```

It asks for the repository folder, the password file (created for you, mode 600), the daily time and the retention. It then writes `backup.env`, initialises the repository and schedules the daily run in your user crontab.

### Manual setup, step by step

1. Choose a destination **outside this machine** if you can: a mounted external disk, a NAS, or a remote `sftp:` or `s3:` repository.
2. Create the repository password and keep a copy somewhere else. Without it, the repository cannot be read:
   ```bash
   mkdir -p ~/.config/heimdall
   ( umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > ~/.config/heimdall/restic-password )
   ```
3. Copy `backup.env.example` to `backup.env`, set `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE`, then the retention (`KEEP_DAILY`, `KEEP_WEEKLY`, `KEEP_MONTHLY`). Without retention, nothing is ever removed from the repository. `bash backup.sh --help` describes every variable, including SFTP and S3.
4. Initialise the repository, then try a dry run:
   ```bash
   bash backup.sh init
   bash backup.sh run --dry-run
   ```
5. Run the first backup, then schedule it every day:
   ```bash
   bash backup.sh run --yes
   bash backup.sh schedule 02:30
   ```
   Without `crontab`, call `bash backup.sh run --yes` from a systemd timer or from your own scheduler.
6. Check the state, and test a restore regularly:
   ```bash
   bash backup.sh status
   bash backup.sh check
   bash backup.sh restore <snapshot> /path/to/empty/folder
   ```

`bash backup.sh unschedule` stops the daily run. Backups are reported late when the last successful one is older than `BACKUP_MAX_AGE_HOURS` (48 by default, set in `.env`). On Windows, run `backup.sh` from WSL.

The "Local copy" tab of the Administration page makes a copy of the database only, kept on this machine. It is not a backup.

## Security and evidence handling

- Keep the platform on a trusted network until the deployment has been reviewed for its environment.
- Replace the initial account passwords and every placeholder in `.env`.
- `AUDIT_HMAC_KEY` is mandatory, generated by `start.sh` and `start.ps1` and passed by Compose. The backend refuses to start if it is missing, equal to `JWT_SECRET` or left as `CHANGEME`.
- `REPORT_SIGNING_KEY` signs the report packages. Create it once with `openssl rand -hex 32`, add it to `.env` and recreate the backend.
  - Keep a copy outside the server. The `.env` file is part of the backups made by `backup.sh`, unless `BACKUP_INCLUDE_ENV=0`. If the key is lost, existing packages can still be verified, but new ones need a new key.
  - To rotate it, replace the value and recreate the backend. Packages already prepared do not change, and the old public key stays listed in Administration, Signing.
  - After a rotation, give the new fingerprint to your recipients by phone or in person. If the old key was exposed, tell them the date from which packages signed with it must not be trusted.
- Review TLS, CORS, upload limits, MinIO exposure and host firewall rules before remote access.
- The backend mounts the Docker socket for the operations panel. Treat backend administrator access as host-sensitive and remove that capability if it is not needed.
- ClamAV scanning does not make an uploaded file safe to open outside the analysis workflow.
- Audit hash chains can reveal some forms of modification or deletion; they are not, by themselves, a legal chain-of-custody guarantee.
- Test backup and restore procedures with representative evidence before using the platform for real cases.

## Development

Backend:

```bash
cd backend
npm install
npm run dev
npm run typecheck
```

Frontend:

```bash
cd frontend
npm install
npm run dev
npm run typecheck
npm run i18n:check
npm run build
```

The test suites and the CI workflow stay on the maintainers' machines and are not part of this repository, so `npm test` finds nothing to run on a fresh clone. Changes are verified against them locally before each release.

Node.js 24 is used by the Docker images. Runtime changes should also be tested through Docker Compose because networks, health checks, volumes and proxy timeouts are part of the application.

## Repository guide

```text
backend/      API, services, workers and parsers
frontend/     React application
db/           schema, migrations and migration tooling
docker/       Traefik and VolWeb support files
```

Useful starting points:

- [Changelog](CHANGELOG.md)
- [User tutorial](TUTORIAL.md)

## Project and community

Questions and feedback are welcome on [Discord](https://discord.gg/sx7DnNYMNF). For a bug or a proposed change, open a GitHub issue with the affected version, reproduction steps and relevant logs with sensitive case data removed. Report suspected vulnerabilities privately by following the [security policy](SECURITY.md), not through a public issue or Discord.

Heimdall relies on open-source work from the wider DFIR ecosystem, including Zimmerman Tools, Hayabusa, VolWeb, Volatility 3, ClamAV, SigmaHQ, YARA communities and MITRE ATT&CK. Check the upstream licences of bundled or downloaded tools before redistributing images.

## License

[MIT](LICENSE) © Heimdall DFIR contributors
