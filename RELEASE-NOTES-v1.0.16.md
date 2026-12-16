# ADR Attack Surface Management v1.0.16

## Branding and Asset Group presentation
- Rebranded the current application and documentation to ADR.
- Sidebar and login branding now load `/adr-logo.png`; the frontend image build copies `frontend/adr-logo.png` to the static public directory when present.
- Asset Group contains exactly: Overview, Report, Subdomains, Services, URLs, Directories, Technologies, Findings, Scan History and Scope.
- Technologies are presented as one row per observation with product and detected version together. HTTP security-header observations are not stored as technologies.
- HTTP Security Header missing/present observations are shown in each subdomain row and hostname detail view.
- Threat Hunt includes one global search input across CVEs/advisories, Exploit-DB/shellcode, IOC/ATT&CK, assets, technologies and findings.

## Network ASM
- Added authorized CIDR scope registry, bounded Nmap service/version discovery, device/service inventory, passive vendor exposure checks, optional read-only SNMPv2c `public` community check, network history and bounded tcpdump capture.
- Nmap uses `-sV -v` with Nmap's default common TCP port selection and XML output solely for structured parsing. It does not use `-p-` or scan all 65,535 ports.
- Nmap assessment targets are constrained to at most 256 addresses per job. Capture targets are limited to 64 addresses, 5–60 seconds, 5,000 packets and a 96-byte snap length.
- Network vendor/service observations are promoted to the central Findings catalogue with stable fingerprints and a summary risk level.

## Credential Security Assessment (THC-Hydra)
- Added a dedicated Network ASM submenu for authorized credential assessment.
- Supports SSH, Telnet, FTP, HTTP GET and HTTPS GET authentication modules when compatible with the target service.
- Limits each job to at most five explicitly supplied one-to-one account pairs, one thread, at least five seconds of delay, and a 15-second maximum connection timeout.
- Requires an active approved CIDR, a separate explicit authorization confirmation and an authorization reference matching the approved scope.
- Credential pairs are stored only in mode-0600 temporary files during job execution, then removed. Passwords are not stored in PostgreSQL, worker logs, dashboard results or findings.
- Supports selection of already inventoried network devices for integrated assessment context, as well as standalone target entry.

## RBAC
- Added Administrator, Network Operator, Analyst and Viewer roles with API-side enforcement.
- Only Administrators can manage user accounts and approve/register authorized network scopes.
- Network Operators can run Nmap, traffic capture and credential assessment jobs against pre-approved scopes.
- Analysts can operate ASM scans, threat-intelligence sync/correlation and finding/incident workflows.
- Viewers are read-only.
- User passwords are stored as salted PBKDF2 hashes; login sessions are time-limited.
- SQLite session-expiry comparisons normalize naive datetimes as UTC for local testing and development compatibility.

## Important scope and operational notes
- The bundled vendor checks are passive service/banner/port exposure observations. They are not authenticated configuration-compliance audits for Cisco, MikroTik, TP-Link, Ubiquiti or Ruijie devices.
- The optional SNMP check tests only whether SNMPv2c community `public` returns the system-description OID; it does not attempt write access and a negative result does not prove the device is securely configured.
- HTTP/HTTPS Hydra support currently uses HTTP GET authentication (typically Basic Auth). Complex HTML form, CSRF and session-based workflows require a different Hydra module/profile and are not implemented by this profile.
- tcpdump capture runs in the scan-worker container's network namespace, not as an external physical-network TAP. Captures include only traffic visible to that container interface.
- `adr-logo.png` is not included in this archive because the supplied server path is not mounted in the build environment. Preserve the existing file at `frontend/adr-logo.png` when applying the source ZIP; the Dockerfile will publish it as `/adr-logo.png` during the web image build. The ADR wordmark remains as a text fallback if the image is missing.

## Validation
- Backend test suite: 56 passed, 1 skipped.
- Python bytecode compilation: passed.
- FastAPI application import and required-route smoke check: passed using import-only stubs for `celery` and `croniter`, which are not installed in the local validation environment.
- RBAC HTTP smoke test: passed using a temporary SQLite database and import-only `celery`/`croniter` stubs.
- Docker Compose YAML parse: passed.
- Frontend TSX syntax parse: passed. A complete Vite production build was not verified because frontend packages were unavailable in the offline validation environment.
