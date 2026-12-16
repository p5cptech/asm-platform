<<<<<<< HEAD
# ADR Attack Surface Management v1.0.18

A self-hosted Attack Surface Management (ASM) application for authorized external asset inventory, reconnaissance workflows, vulnerability findings, and vulnerability-intelligence correlation.

The interface follows a restrained professional security-console style: charcoal surfaces, compact data tables, muted typography, and a limited red accent. It intentionally avoids gradients, neon effects, assistant-style visual elements, and decorative AI branding.

> **Project status:** this is a functional starter implementation / MVP, not a certified or production-hardened enterprise release. Review the limitations in this document before connecting it to production assets.

## 1. Main capabilities

- **Dashboard:** asset and group totals, open finding counts, incident counts, recent scan jobs, and severity/category summaries.
- **Asset Groups:** generated automatically from Full Scan history, one root-domain group per authorized root domain. Discovered subdomains are automatically associated with their root-domain group. Each group contains subdomains, observed services, URLs, technologies, findings, scope records, and scan history.
- **Scope control:** active scanning requires an explicitly authorized root domain. Domain matching uses DNS label boundaries, so `app.example.com` matches `example.com`, while `notexample.com` does not. Expired or pending scope entries are not eligible for active scans.
- **Scan management:** full discovery workflow, vulnerability scan, individual CLI tool execution, scheduled scans, job history, and live log polling.
- **All Findings:** normalized scanner observations and security findings with severity, evidence, source, and workflow status.
- **Vulnerabilities:** CVEs actually detected by scanner output on inventoried assets; global CVE records are not shown here merely because they exist in NVD.
- **Threat Hunt:** a global intelligence workspace with CVEs, non-CVE advisories, Exploit-DB exploits/shellcodes, IOCs (Feodo Tracker, ThreatFox, URLhaus), and MITRE ATT&CK knowledge objects. CVE, EDB, IOC, and ATT&CK details are available from the row detail view.
- **Incidents:** manual incident register and status workflow. Telemetry-based incident detection requires an external Wazuh / SIEM / EDR integration and is not implemented in this starter.
- **Activity & Audit:** record of key operator and system actions.

## 1.1 v1.0.7 scan inventory improvements

- Full Scan now invokes the web-discovery stages after HTTP probing: Nmap, cURL crawl, Katana, Waybackurls, GAU, WhatWeb, Wafw00f, Dirsearch and Nuclei.
- cURL follows only same-scope links after checking the authorized root, captures disclosed `Server` and `X-Powered-By` headers, and handles compressed HTTP response bodies.
- Nmap runs with the exact command profile `nmap -sV -v <target>`. It uses Nmap default port selection (the 1,000 most common TCP ports); it does not use `-p-` and does not scan all 65,535 TCP ports. Full Scan batches resolved in-scope IPs and retains the configured target/stage limits. Disclosed Apache/nginx/IIS service banners also populate `web_server` and Technology inventory.
- Katana uses JSONL and a target-list input. Dirsearch/FFUF run at a bounded per-host rate against all eligible HTTP-live hosts; each host has an individual timeout so a single slow origin does not block the entire workflow indefinitely.
- Nuclei receives a deduplicated selection of both live host roots and discovered URL endpoints. Finding records remain scanner observations and still require analyst validation.
- Asset Group URLs, Findings and Scan History are refreshed after a scan reaches a terminal status; the Technologies view refreshes with the latest asset inventory.
- Process output is read asynchronously so a silent CLI process still obeys the configured timeout.

## 1.1 v1.0.6 intelligence catalogue improvements

- The first NVD catalogue sync is paginated until `startIndex` reaches the API `totalResults`; earlier v1.0.5 metadata is considered incomplete and triggers a one-time full baseline.
- GitHub Advisory uses a full reviewed-advisory baseline with cursor pagination, then switches to a modified-date delta.
- Exploit-DB imports both official metadata CSV indexes and stores every upstream column in `source_record` for the detail view. Search matches title, author, platform, path, codes, tags, aliases and the original source metadata.
- The Threat Hunt UI separates CVE records from Exploit-DB listings. A CVE Catalogue search is not expected to return every EDB entry because many Exploit-DB rows do not contain a CVE ID.
- Each Exploit-DB result provides an EDB-ID, upstream detail link, download reference and a local detail panel with the source metadata. The payload itself is not stored or executed.
- Daily source sync remains scheduled using `INTEL_SYNC_HOUR`, `INTEL_SYNC_MINUTE`, and `DEFAULT_TIMEZONE`; each source reports its own outcome so one failed feed does not stop the remaining sources.


## v1.0.8 intelligence and retention corrections

- Exploit-DB sync now prefers the Offensive Security-maintained GitLab feed (`gitlab.com/exploit-database/exploitdb`) before GitHub mirrors. GitHub is fallback-only and is marked degraded because mirrors can lag recent entries.
- The importer validates the set of upstream EDB IDs against local rows, reports row totals/origin/skips/duplicates, and preserves all 17 metadata columns for both exploits and shellcodes.
- Date parsing uses source-native values and never fabricates `1970-01-01`. Existing epoch sentinels are blanked at startup; run Sync Exploit-DB to repopulate current source dates.
- Exploit Database tab count includes Exploits and Shellcodes; use the kind selector to browse each. The official site may also search exploit-body text; ASM indexes the official CSV metadata fields and does not download exploit payloads.
- Threat Hunt includes CVEs, non-CVE advisories, Exploit-DB, IOCs and MITRE ATT&CK. Feodo Tracker is public; ThreatFox and URLhaus require `ABUSECH_AUTH_KEY`. External intelligence is not a local detection.
- Scan jobs, logs, normalized inventory and gzip-compressed raw CLI artifacts are stored in PostgreSQL. Named Compose volumes survive `docker compose down` / `docker compose up`; `docker compose down -v` deletes them. SQL-only deletion is documented in `docs/database-retention.md`.
- Nmap uses a bounded batch/stage budget. A failed or expired Nmap batch is recorded as a warning and later web-discovery and Nuclei stages continue.


## v1.0.11 scan inventory reliability fixes

- Nmap runs without XML/output/tuning flags so the executed command remains `nmap -sV -v <target>`. Its normal verbose output is parsed for open ports, services and disclosed versions, then associated back to DNS/HTTP-inventoried assets.
- Nmap service products and service names also populate Technology observations. HTTPx IP fields are normalized whether returned as a scalar string or a list; invalid fragments are discarded rather than accidentally storing a single character as an IP.
- Full Scan retries web reachability with the scoped cURL crawler when HTTPx has not produced live URLs. HTTPS is attempted first and the crawler can fall back to HTTP. The workflow refreshes live URL candidates after cURL and then starts Katana against the responsive in-scope URLs.
- Katana, Waybackurls, GAU, WhatWeb, Wafw00f, Dirsearch and Nuclei stages are isolated so a failure in one stage is logged and does not prevent subsequent stages. Passive archive collection does not depend on a successful HTTPx result.
- WhatWeb uses its native JSON log output for technology normalization. Dirsearch JSON reports, JSONL rows and common text-output rows are normalized into URL observations; findings for sensitive paths remain marked as potential and require analyst validation.
- Asset Group detail adds a dedicated **Directories** tab sourced from Dirsearch observations. Services and Technologies are loaded from the persisted asset inventory; Nmap/XML artifacts and raw scanner output remain stored in PostgreSQL.
- Nmap console output is retained as scan evidence. Nmap uses its default common-port selection rather than an all-port scan.

## 2. Technology stack

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript, Vite |
| UI | Hand-written CSS, Lucide icons, Recharts |
| API | Python 3.12, FastAPI, Pydantic |
| ORM / Database | SQLAlchemy 2, PostgreSQL 16 |
| Background jobs | Celery, RabbitMQ |
| Cache / task result | Redis 8.2 |
| Realtime job view | API polling of scan job log events |
| Scan evidence persistence | PostgreSQL `scan_artifacts` (gzip-compressed raw CLI output) |
| Scan execution | Isolated application worker container and CLI adapters |
| Deployment | Docker Compose, Nginx |
| Optional object storage service | MinIO Compose profile (service available; application artifact backend remains local volume in this version) |

React is used for the operator interface. Python is used for the API, orchestration, intelligence collectors, parsing, and CLI adapters. Security tools are not implemented as browser-side scripts.

## 2.1 Go scanner image build and network reliability

The backend image builds its Go-based scanners inside Docker. Binaries installed on the WSL host (for example `/home/<user>/go/bin`) are not automatically available inside Docker images. The builder uses a configurable `GO_GOPROXY` chain, retries each Go tool installation, and uses BuildKit cache mounts to reduce repeated module downloads. The default chain is:

```text
https://goproxy.io|https://proxy.golang.org|direct
```

Go checksum verification remains enabled. If your network only permits a particular proxy, set `GO_GOPROXY` in `.env` to a reachable proxy chain before building. Example:

```bash
# Example only: use the proxy reachable from your network.
GO_GOPROXY=https://proxy.golang.org|direct
```

Build backend services with readable output:

```bash
docker compose build --progress=plain api scan-worker intel-worker scheduler
```

## 3. Quick start

Requirements:

- Docker Engine and Docker Compose plugin.
- Internet access during the first image build, so Python and Go-based scanner dependencies can be downloaded.
- At least 4 CPU cores and 8 GB RAM recommended for a small test deployment. Initial NVD import can need additional time, CPU, memory, and network capacity.

```bash
unzip ADR-ASM-v1.0.18.zip
cd asm-platform
cp .env.example .env
```

Edit `.env` before starting. Set unique passwords and a long API token. Generate tokens/passwords with:

```bash
openssl rand -hex 32
```

Generate separate values for the API token, PostgreSQL, RabbitMQ, and optional MinIO. Do not reuse the same secret. Example values to set in `.env`:

```dotenv
ASM_API_TOKEN=PASTE_A_LONG_RANDOM_TOKEN_HERE
POSTGRES_PASSWORD=REPLACE_WITH_A_UNIQUE_PASSWORD
RABBITMQ_PASSWORD=REPLACE_WITH_A_UNIQUE_PASSWORD
NVD_API_KEY=
GITHUB_TOKEN=
```

Then start the stack:

```bash
docker compose up --build -d
```

Open:

- Web UI: <http://localhost:3000>
- API health through the same-origin Nginx proxy: <http://localhost:3000/health>
- OpenAPI docs (direct local API): <http://localhost:8000/docs>

The browser sends `/api/*` requests to the Web UI origin. Nginx inside the web container proxies those requests to FastAPI on the private Compose network. This avoids browser CORS failures and avoids hard-coding a `localhost:8000` API URL into the frontend bundle.

For first use, configure either `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD` in `.env` (minimum 12 characters) before starting, or retain a long `ASM_API_TOKEN` and use the administrator-token option on the sign-in page. The initial admin can then create named users under **User & RBAC**. Named users authenticate with expiring sessions; the API token is reserved as a break-glass administrator credential.

The API and Web UI ports are bound to `127.0.0.1` by default. For remote access, put a TLS-enabled reverse proxy or VPN in front of the services, update CORS origins, and retain authentication. Do not simply change the bind address to `0.0.0.0` on an untrusted network.

## 4. First-run sequence

1. Open **Add → Full Scan**.
2. Enter one root domain, for example `example.com`.
3. Enter an authorization reference when available and confirm that the operator is authorized to assess the root domain.
4. Queue the scan. The worker creates the corresponding Asset Group automatically when the job begins and records the root domain as its authorized scope.
5. Review discovered subdomains, services, URLs, technology evidence, findings, and the group's **Scan History** tab.
6. Run later scans against the existing group to update the same inventory instead of creating duplicate groups.
7. Add or correct product and version evidence in the group's Technologies view when the scanner cannot confidently identify the product version.
8. Open **Threat Hunt** and run an intelligence sync. Review the global CVE catalogue and, separately, run asset correlation to identify potential product/version exposure.

### Asset Group behavior

- Asset Groups are not created manually. They are generated from authorized Full Scan jobs and their scan history.
- Each root domain has one corresponding Asset Group. A later scan of the same authorized root domain reuses that group.
- Discovered subdomains are associated automatically using DNS label-boundary matching; `app.example.com` matches `example.com`, while `notexample.com` does not.
- The same global asset may belong to more than one group through membership records when evidence links it to multiple authorized scopes.
- IP addresses, ports, services, technologies, and discovered URLs are related inventory records; they do not automatically grant permission to scan unrelated infrastructure.
- CNAME targets are not automatically expanded into scope. Third-party SaaS/CDN/hosting infrastructure requires separate authorization.
- Group detail includes a **Scan History** tab showing the jobs associated with that root domain.

## 5. Scan workflows

### Full Scan

The current full-scan workflow performs the following stages against one explicitly authorized root domain or a root domain already present in an authorized Asset Group:

1. Subdomain discovery with Subfinder.
2. DNS resolution with DNSx.
3. HTTP probing and metadata collection with HTTPx.
4. Top-100 TCP connect port discovery with Nmap.
5. Automatic Asset Group creation or reuse for the root domain.
6. Asset and service inventory update.

### Vulnerability Scan

Runs Nuclei against previously observed HTTP-live assets in the selected authorized group. The adapter uses a conservative template/tag selection and excludes intrusive categories such as DoS, fuzzing, and brute force. A CVE appears in **Vulnerabilities** only when a scanner reports it (currently Nuclei CVE-tagged output). A scanner result is a lead that must be validated by an analyst; it is not automatically proof of exploitability or compromise.

### Individual Tool

The tool registry exposes a standalone run form for each registered adapter. Each run is still constrained by the group's active authorized scope. Arguments are assembled as a subprocess argument list; shell command concatenation is not used.

### Scheduled Scan

Schedules use a cron expression and timezone (default `Asia/Jakarta`). The scheduler checks due schedules each minute. Only Full Scan and Vulnerability Scan can be scheduled in this version.

## 6. Tool availability

The backend reports whether a binary is installed in the execution container. The current Docker image installs:

| Tool | Included |
|---|---:|
| Subfinder | Yes |
| DNSx | Yes |
| HTTPx | Yes |
| Nmap | Yes |
| Katana | Yes |
| Waybackurls | Yes |
| GAU | Yes |
| Nuclei | Yes |
| WhatWeb | Yes |
| Wafw00f | Yes |
| Amass | No — add separately |
| Assetfinder | No — add separately |
| Findomain | No — add separately |

The UI displays missing binaries as **Missing**. A tool being listed in the registry does not mean the binary has been installed. Tool versions are pinned in the backend Dockerfile where practical; review and update pins through change control.

Nmap is configured for unprivileged TCP connect scanning. This avoids requiring privileged container capabilities but is not equivalent to SYN scanning.

## 7. Threat Intelligence sources and actual implementation status

The source registry is visible in **Threat Hunt → Sources** and **Settings**. Each source has an execution state, last attempt, last success, record counts, and error text.

| Source | Current implementation | Important limitation |
|---|---|---|
| NVD | Full paginated CVE baseline; later incremental modified-date sync with two-day overlap and pagination | v1.0.6 deliberately runs a fresh full baseline once because earlier builds could show only a first page / partial catalogue. Configure `NVD_API_KEY` to improve API throughput. |
| CISA KEV | Daily catalogue JSON ingestion; marks CVEs as known exploited | A KEV match is exploitation intelligence, not evidence that the local asset was compromised. |
| FIRST EPSS | Downloads the daily compressed full CSV and updates locally known CVE rows | Current score and percentile are retained; historical daily EPSS time-series is not implemented. |
| Exploit-DB | Imports both current upstream `files_exploits.csv` and `files_shellcodes.csv` from the Offensive Security-maintained GitLab project, retains source-native fields and CVE links | Metadata only; exploit/shellcode payload code is not downloaded or executed. GitLab is preferred over potentially stale GitHub mirrors. |
| GitHub Advisory Database | Full paginated baseline of reviewed global advisories; later modified-date sync with two-day overlap | Public endpoint can be queried without a token; `GITHUB_TOKEN` increases API rate-limit capacity. Package matching still depends on package inventory. |
| MITRE ATT&CK | Imports Enterprise, Mobile and ICS STIX objects into the searchable knowledge base | ATT&CK objects are knowledge records, not local detections. |
| Feodo Tracker | Imports public botnet C2 IP blocklist as IOC records | IOC leads must be validated against local telemetry. |
| ThreatFox | Imports recent threat IOCs | Requires `ABUSECH_AUTH_KEY`; limited to a recent IOC window. |
| URLhaus | Imports recent malware-distribution URLs | Requires `ABUSECH_AUTH_KEY`; recent feed, not a permanent historical archive. |
| OSV.dev | Registered as a connector requiring package inventory | Package matching is not active until PURL/ecosystem/name/version inventory is implemented. |
| Vendor Advisories | Registered as a connector placeholder | Vendor-specific feeds / watchlists must be configured; there is no generic universal vendor feed. |

### Threat Hunt vs Vulnerabilities

- **Threat Hunt** is the external/global intelligence catalogue. It includes **CVE Catalogue**, **Other Advisories**, **Exploit Database** (exploits and shellcodes), **IOCs**, and **MITRE ATT&CK**. The EDB feed uses the maintained GitLab metadata repository first. Click a row or **View** to open imported source metadata and links. The live website can match text inside exploit bodies; ASM searches official CSV metadata and does not download/index exploit payload bodies.
- **Vulnerabilities** is the scan-detection register. It lists CVE IDs extracted from scanner findings (in this release, Nuclei's `cve-id` classification/template metadata) and includes the matched asset, scanner, template, scan job, evidence, and validation status. Generic non-CVE findings remain in All Findings.
- **Asset Correlation** under Threat Hunt is a separate exposure lead derived from product/version intelligence matches. It must not be described as a scanner-confirmed detection.

Daily intelligence refresh is scheduled at `INTEL_SYNC_HOUR:INTEL_SYNC_MINUTE` in `DEFAULT_TIMEZONE` (default 23:10 Asia/Jakarta). Asset-intelligence correlation is scheduled one hour later. You can also start source sync and correlation manually from the Threat Hunt page.

A first full NVD baseline is materially larger than a daily delta. v1.0.6 uses a catalogue-version marker to force a one-time full baseline after upgrading from the earlier partial-import implementation. Exploit-DB downloads both full metadata CSV indexes during each daily sync. v1.0.8 prefers the current OffSec GitLab project and reports source origin plus upstream EDB-ID validation; GitHub is fallback-only. Monitor source status, origin, record totals and sync history. A degraded source means a fallback or cached feed was used; freshness is not confirmed.

## 8. Correlation and match confidence

The correlator checks available product and version evidence against imported vulnerability data and combines it with indicators such as CISA KEV, EPSS, public exploit references, and observed internet-facing HTTP service status.

The result is a **prioritized potential exposure**, not an assertion that a vulnerability has been confirmed on the host. Product banners can be incomplete, vendor backports can invalidate naive version comparisons, and CPE matching can be broad. Review the evidence, confirm the exact vendor/product/version and configuration, and validate with an approved non-destructive check.

Use the Asset Group **Technologies** tab to enter analyst-confirmed product and version evidence when scanners cannot identify it. This improves matching quality, but it does not replace vendor-specific validation.

## 9. Security and operating boundaries

- Only add domains and infrastructure for which the organization has written authorization.
- Keep group scope pending until authorization has been reviewed and recorded.
- Do not add broad public suffixes, shared hosting domains, or third-party platforms as root scope.
- Use a dedicated host/container environment for scanning. Avoid running the application as a privileged container.
- Keep `ASM_API_TOKEN`, database credentials, broker credentials, and API keys out of source control.
- Use a TLS reverse proxy, restricted network access, backups, monitoring, and secrets management for production.
- This starter has a single shared API token, not full enterprise RBAC, SSO, or per-user authorization. Those features must be implemented before a multi-user production rollout.
- The `create_all` startup behavior creates missing tables for a new database; it is not a schema migration system. Use Alembic and a reviewed migration process before evolving an existing production database.
- Back up PostgreSQL before upgrades. Scan jobs, logs, normalized assets, findings and compressed raw scanner outputs are stored in PostgreSQL. `docker compose down` preserves named volumes; `docker compose down -v` deletes persistent volumes and all stored data. Use SQL to delete scan records; no in-app scan-results delete control is provided. See `docs/database-retention.md`.

## 10. Useful commands

```bash
# View service status
docker compose ps

# Follow API logs
docker compose logs -f api

# Follow scan worker logs
docker compose logs -f scan-worker

# Follow intelligence worker and scheduler logs
docker compose logs -f intel-worker scheduler

# Restart stack after configuration changes
docker compose up -d --build

# Stop containers without deleting persistent data
docker compose down

# Back up PostgreSQL and scan artifacts
./scripts/backup.sh
```

## 11. Known implementation gaps

The following are intentionally not represented as completed features in the UI or API:

- Full enterprise RBAC / SSO / granular tenant isolation.
- Incident detection from Wazuh, SIEM, EDR, firewall, or IDS telemetry; Incident Check currently records that a telemetry integration is needed, while incident records are manually managed.
- PDF / XLSX report generation; Report History is an explicit placeholder.
- Complete ingestion of MITRE ATT&CK technique objects.
- OSV package matching and vendor-specific advisory connectors.
- EPSS historical score storage.
- A formal database migration framework (Alembic).
- Production-grade distributed scan sandboxing and per-tool resource policies.

See `docs/ASM-Enterprise-Blueprint.md` for the longer design blueprint and `docs/OPERATIONS.md` for operational notes.

## Scanner runtime: Nmap and web discovery

Nmap is the port/service discovery engine (Naabu is not installed). Web ASM / Full Scan invokes `nmap -sV -v <target>` and uses Nmap default port selection. The dedicated Network ASM module invokes `nmap -sV -v -p- --open -oX - <authorized-target>` to enumerate all TCP ports and report open ports only. Network ASM enforces the active authorized CIDR scope, a maximum of 256 IP addresses per job, and the configured execution timeout; full-port service detection may take substantially longer.

The Full Scan workflow now continues beyond DNS and HTTP probing:

1. Subfinder passive subdomain discovery.
2. DNSx resolution and HTTPx service probing.
3. Nmap service/version identification.
4. Bounded same-scope cURL page crawling; captures `Server`, `X-Powered-By`, status, content type, IP and links. The crawler does not automatically follow off-scope redirects.
5. Katana crawling with JSONL output, JavaScript endpoint parsing and `robots.txt`/sitemap discovery.
6. Waybackurls and GAU historical URL collection per authorized root.
7. WhatWeb technology fingerprinting and Wafw00f detection.
8. Dirsearch content discovery (bounded rate/threads/runtime) on a limited set of live hosts.
9. Nuclei checks over live roots and a capped selection of discovered endpoints.

cURL/HTTPx/WhatWeb/Nmap server observations are normalized into Technology records when a product/version is actually disclosed. Servers that suppress or rewrite their `Server` header may not reveal an exact version; absence of a version is not evidence that a host has no web server. URLs and technologies appear after a completed scan and page refresh, not merely when a job is queued.

Rebuild the scanner image and web/API services after upgrading:

```bash
docker compose build --progress=plain --no-cache api scan-worker intel-worker scheduler web
docker compose up -d --force-recreate api scan-worker intel-worker scheduler web
```

Verify the actual scan worker image contains the tools:

```bash
docker compose exec scan-worker sh -lc 'for t in subfinder dnsx httpx nmap curl katana waybackurls gau whatweb wafw00f dirsearch nuclei hydra snmpget tcpdump; do printf "%-14s" "$t"; command -v "$t" || true; done'
```


## v1.0.17 — Network full-port scan and Docker capability build fix

- Network ASM now runs `nmap -sV -v -p- --open -oX - <authorized-target>`: TCP ports 1–65535 are scanned and only open ports are reported, while service/version detection and XML parsing are retained.
- Web ASM / Full Scan remains on the previously requested `nmap -sV -v <target>` profile; this change applies only to the dedicated Network ASM module.
- Docker image build no longer fails when `setcap` cannot apply file capabilities (for example, on a build filesystem that does not support them) or when an installed tool path is a symlink. Capability assignment is attempted only for regular, non-symlink binaries and otherwise emits a warning.
- Network Scope authorization and the existing limit of 256 addresses per Network ASM assessment remain enforced. Full-port service detection can take longer than the prior default-port scan.

## v1.0.16 — ADR rebrand, Network ASM, Hydra and RBAC

- **Branding:** current UI and API use ADR branding. The frontend Docker build copies `frontend/adr-logo.png` into the static web root as `/adr-logo.png` when that source file exists. Keep the logo at `frontend/adr-logo.png` before rebuilding the `web` image; the binary logo is not embedded in this source archive.
- **Asset Group:** the group submenu is Overview, Report, Subdomains, Services, URLs, Directories, Technologies, Findings, Scan History and Scope. HTTP Security Header observations are shown on each Subdomains row and in the hostname detail. Missing headers are not technology records and are not automatically confirmed vulnerabilities.
- **Technologies:** one observation per row, with the product and detected version together (for example `Bootstrap 5.0.2`, `WordPress 7.1.5`, `PHP 8.2.12`). Versions are displayed only when present in scanner evidence.
- **Threat Hunt:** one global search box searches local CVE/advisory, Exploit-DB/shellcode, IOC/ATT&CK, asset, technology and finding records.
- **Network ASM:** administrator-approved CIDR scopes; Nmap service enumeration (`-sV -v -p- --open` plus XML output for structured parsing) across all TCP ports, reporting open ports only; inventory, passive vendor/banner audit, optional read-only SNMPv2c `public` community probe, bounded tcpdump capture, and history. Network targets are limited to 256 addresses per Nmap job; traffic capture is limited to 64 addresses, 60 seconds, 5,000 packets and 96 bytes per packet. The capture runs in the scan-worker network namespace, so it records traffic visible to that container rather than acting as a network tap for every host on a physical LAN.
- **Credential Security Assessment:** THC-Hydra tests only one-to-one pairs supplied explicitly by an administrator, up to five pairs per assessment, one thread and at least five seconds between attempts. It does not generate a Cartesian username/password spray. Wordlists are temporary mode-0600 files and are deleted by the worker; passwords are not stored in PostgreSQL, logs or reports. SSH, Telnet and FTP modules are used directly. HTTP/HTTPS uses Hydra's HTTP GET authentication module (typically Basic Auth); complex HTML form / CSRF workflows are not supported by this profile. The target must be in an active authorized scope and the exact authorization reference must match.
- **Vendor audit limits:** the bundled Cisco, MikroTik, TP-Link, Ubiquiti and Ruijie checks are passive observations based on discovered services, banners and exposed management ports. They are not authenticated configuration-compliance audits. SNMP currently checks only whether the default SNMPv2c `public` community returns the system-description OID; it does not perform write operations.
- **RBAC:** Administrator can manage users and approve network scopes; Network Operator can run network assessments, captures and credential assessments against approved scopes; Analyst can run ASM scans, sync/correlate intelligence and update findings/incidents; Viewer is read-only. User management endpoints are API-protected. Passwords are stored as salted PBKDF2 hashes and sessions expire based on `AUTH_SESSION_HOURS`.

### First administrator and logo setup

Set one of the following before startup:

```dotenv
# Recommended first-run named administrator
INITIAL_ADMIN_USERNAME=adr-admin
INITIAL_ADMIN_PASSWORD=USE_A_UNIQUE_PASSWORD_OF_AT_LEAST_12_CHARACTERS

# Keep a separate break-glass token if desired
ASM_API_TOKEN=USE_A_LONG_RANDOM_TOKEN
RBAC_ENABLED=true
AUTH_SESSION_HOURS=12
```

If a user database already exists, startup does not replace existing accounts. Log in with an existing admin or the configured API token and manage named accounts in **User & RBAC**. To include the existing logo in the web image, preserve/copy it to `frontend/adr-logo.png` (the server path in the deployment is `/var/www/mrahmatt74/asm-platform/frontend/adr-logo.png`) and rebuild `web`.

## Troubleshooting: Web UI reports `Failed to fetch`

This release no longer asks the browser to call `http://localhost:8000` directly. The frontend uses relative `/api/*` requests, and Nginx inside the `web` container proxies them to the `api` service over the private Compose network. Do not set `VITE_API_BASE=http://localhost:8000` for the Docker deployment.

Rebuild both images and recreate the web/API services after upgrading:

```bash
docker compose build --no-cache web api

docker compose up -d --force-recreate api web

docker compose ps
curl -i http://127.0.0.1:3000/health
```

The health request should return HTTP 200 with `{"status":"ok"}`. If it fails, inspect:

```bash
docker compose logs --tail=100 api web
```

The web container must be able to resolve the Compose service name `api`; do not configure the Nginx upstream as `localhost:8000`, because `localhost` from inside the web container refers to the web container itself.


## v1.0.3 — Nmap and CVE menu separation

- Naabu has been removed from the tool registry and Full Scan workflow. Nmap is the sole port and service discovery engine in this release.
- Full Scan runs Nmap against the resolved, in-scope inventory using TCP connect mode, service/version detection, and the top 1,000 common TCP ports, exporting XML for structured ingestion.
- Threat Hunt displays the global CVE/advisory intelligence catalogue sourced from the configured intelligence feeds.
- Vulnerabilities displays only CVEs found in scanner output (currently Nuclei CVE-tagged findings). Potential product/version correlations remain under Threat Hunt and are not presented as scan-confirmed detections.
- Nuclei findings store normalized CVE IDs, template ID, CVSS evidence, scan job ID, and raw scanner evidence.
- The IntelSource status column is widened for long operational states such as `awaiting_package_inventory`.
- Exploit-DB ingestion now flushes/uniquely reuses canonical CVE rows to avoid duplicate-key inserts when several exploits reference the same CVE.
- GitHub rate-limit failures return actionable guidance to configure `GITHUB_TOKEN`.

For existing PostgreSQL installations, startup performs an in-place widening of `intel_sources.status`. The database volume is retained.

## v1.0.4 build note

The Go tool-builder enables CGO and installs `build-essential` because Katana's `go-tree-sitter` dependency requires CGO for JavaScript parsing. Nmap remains the port scanner; Naabu is not installed. See `RELEASE-NOTES-v1.0.4.md` for upgrade steps.


## v1.0.18 — Long scan output and inventory coverage

- Scan tool output, persisted scan logs, API retrieval and the live console support up to 999,999 lines. Browser polling is incremental and the console retains up to that ceiling.
- Rechecks existing in-scope subdomains on every Full Scan to avoid stale alive counts.
- Removes the 2,000-row URL inventory API ceiling; URL and Directory screens can retrieve up to 999,999 matching records.
- Ensures every HTTP-live subdomain receives a canonical root URL inventory row even when HTTPx/cURL did not save an explicit seed. This makes every responsive host visible in the URL inventory after the next Full Scan.
- Rechecks every DNS-resolved in-scope hostname with cURL over HTTPS and an HTTP fallback, even if HTTPx found only a partial live set. WhatWeb, WAF fingerprinting and Dirsearch/FFUF then run across eligible HTTP-live hosts with per-host rate/timeout controls. The Directories screen distinguishes hits, no hits and failed attempts for each host.
- Adds URL host coverage and Nmap host coverage tables so HTTP-live, URL, directory-hit and service-evidence counts are not conflated.
- Maps Nmap service evidence to all known in-scope aliases sharing the same resolved IP, while preserving metadata that the observation came from a shared IP.
- Web Full Scan Nmap remains the requested default-port profile `nmap -sV -v <target>`. Network ASM uses the full TCP profile `-p- --open`.
- Optional SNMPv2c public-community read-only testing checks every Nmap-up host in the selected approved network target. There is no 64-host SNMP-specific cap; the independent Network Assessment boundary remains 256 addresses. Traffic Capture alone retains its separate 64-address cap.

## ADR ASM v1.0.25 — UI exports

- Technology logos use Simple Icons SVG masks (Simple Icons 13) with vendor colors and initials as offline/unmapped fallbacks.
- The desktop navigation sidebar can be collapsed and the setting persists in the browser.
- Individual Tool execution output can be exported from the job console as TXT, CSV, or JSON.
- Asset Groups → Domain → Report includes a professional print layout. Choose **Save as PDF** in the browser print dialog.
- Vendor advisory feeds and OSV package matching remain explicitly pending configuration and package inventory; see `RELEASE-NOTES-v1.0.25.md`.


## ADR ASM v1.0.26 — Asset Group deletion

- Added an Administrator-only **Delete Asset Group** action aligned with Refresh and scan actions on the Asset Group detail header.
- Added a confirmation modal describing the scope and impact before deletion; cancellation leaves all data unchanged.
- Added an Administrator-only API endpoint to remove the group, its scope/snapshot/schedule records, associated completed scan jobs and artifacts, and assets that are not shared with another Asset Group.
- Shared assets are retained; active queued/running scans block deletion; deletion is recorded in Activity & Audit.


## v1.0.28 — Administrator Scan Cancellation

Administrators can cancel queued and running scan jobs from Scan Management execution history or an Asset Group scan history. Cancellation is API-enforced, audited, retains scan history, revokes queued Celery work when its task ID is available, and cooperatively terminates active CLI process groups. See `RELEASE-NOTES-v1.0.28.md`.


## v1.0.29
See `RELEASE-NOTES-v1.0.29.md` for network queue tracking, per-subdomain technology inventory, and Threat Hunt CVE match status.

## v1.0.30
See `RELEASE-NOTES-v1.0.30.md` for the modern UI layer, compact technology rows, URL extension filters/downloads, Threat Hunt technology→CVE lookup, clickable global search and report exports.

## v1.0.31
See `RELEASE-NOTES-v1.0.31.md` for the Network ASM layout refresh, SNMP community display, per-host Services, technology de-duplication and vulnerabilities derived from Services + Technologies.
=======
# asm-platform
>>>>>>> 089fd7582db6a182df51782d5c748c5ff5154b75
