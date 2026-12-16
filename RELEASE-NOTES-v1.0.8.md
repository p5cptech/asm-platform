# PERIMETER ASM v1.0.8

## Summary

This release focuses on matching Exploit-DB with the maintained upstream catalogue, persistent scan evidence, safer Nmap execution and broader non-CVE Threat Hunt intelligence.

## Exploit-DB synchronization

- Prefer the Offensive Security-maintained GitLab repository (`https://gitlab.com/exploit-database/exploitdb`) for both `files_exploits.csv` and `files_shellcodes.csv`. GitHub mirrors are fallback sources and the source is marked degraded when a fallback is used. The current upstream project is updated regularly; the GitLab package index reported upstream release `20261124` at the time this release was prepared.
- Import all metadata CSV fields and validate the set of upstream EDB IDs against persisted local rows, not only a row count. Source metadata records bytes, checksum, origin, row totals, skipped rows, duplicate IDs and any locally retained IDs not present upstream.
- Improve source date parsing and never display `1970-01-01` as an actual publication date. Existing epoch sentinel values are blanked at API startup; run **Sync Exploit-DB** to repopulate real source dates.
- The Exploit Database tab count now includes both Exploit and Shellcode records; the type selector chooses which subset to browse. Search indexes official CSV metadata fields. Exploit-DB website search can additionally match text within exploit bodies; the CSV metadata index does not download or index exploit payload contents.
- EDB detail views retain all source-native fields, CVE references and canonical detail/download links. The application never downloads or executes exploit payload code.

## Scan persistence

- Every completed scanner stage stores its raw output gzip-compressed in PostgreSQL `scan_artifacts`, linked to `scan_jobs`; output hashes and original/compressed sizes are recorded. Normalized assets, services, technologies, URLs, findings, logs and scan job state are also in PostgreSQL.
- Docker Compose uses named volumes. `docker compose down` followed by `docker compose up` preserves records; `docker compose down -v` removes the volumes and data.
- Scan results are removed through SQL only. No application delete endpoint was added for scan jobs/artifacts. See `docs/database-retention.md` for per-job delete and full scan-inventory reset statements.

## Nmap timeout controls

- Keep the requested `nmap -sV -v` service/version scan profile and XML result parsing.
- Full Scan defaults: `--top-ports 1000` (Nmap top 1,000 common TCP ports), light version probes, 0 retries, 45-second host timeout, maximum 10 IPs per batch, 50 unique resolved IPs per job, 300-second Nmap batch limit and 600-second Nmap stage budget.
- Nmap batch timeout/failure is recorded as a warning and later URL, technology, directory-discovery and Nuclei stages continue. This prevents the previous 1,800-second Nmap timeout from failing the entire Full Scan.
- Config defaults were also aligned so an existing `.env` which omits the new `NMAP_*` keys receives the safer values.

## Threat Hunt scope

- Threat Hunt includes CVEs, non-CVE advisories, Exploit-DB, IOCs and MITRE ATT&CK knowledge records.
- Non-CVE intelligence includes Feodo Tracker IPs, ThreatFox IOCs, URLhaus malware URLs and ATT&CK Enterprise/Mobile/ICS records. ThreatFox and URLhaus require `ABUSECH_AUTH_KEY`; Feodo and MITRE feeds are public.
- These external records remain intelligence leads/knowledge-base records. They are not automatically represented as a locally detected vulnerability or confirmed incident.

## Existing database upgrade

- Keep the existing `.env` and named volumes. Do not use `docker compose down -v`.
- API startup keeps the additive `source_record` and status-column migration and clears old `1970-01-01` Exploit-DB publication sentinels.
- Run an Exploit-DB source sync after deployment to import the current GitLab feed.

## Validation performed

- Backend tests: 35 passed, 1 skipped.
- Python compilation: passed.
- Docker Compose configuration validation: pending if Docker CLI is unavailable in the build environment.
- Full Docker build and live upstream synchronization were not run in the packaging environment; verify the image build and run one manual source sync on the deployment host.
