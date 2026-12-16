# PERIMETER ASM v1.0.6

## Threat Hunt catalogue and detail-view corrections

### Exploit-DB catalogue
- Import both official `files_exploits.csv` and `files_shellcodes.csv` metadata indexes.
- Preserve every source CSV field in `exploit_records.source_record` for source-faithful record details.
- Normalize the current 17-column exploit schema and the legacy shellcode schema.
- Retain entries without CVE identifiers; those records remain searchable in the Exploit Database tab.
- Search includes EDB-ID, title, author, type, platform, port, file path, codes, tags, aliases, application URL and the preserved source metadata.
- Expose EDB detail, official source page, download reference, tags, aliases, screenshot reference and application URL where present.
- Keep exploit and shellcode payload files out of the ASM database; the integration imports metadata only.
- Display separate counts for exploit records, shellcode records and verified metadata records.

### NVD and GitHub catalogue completeness
- NVD initial import now paginates to `totalResults` instead of treating the first 2,000-row page as the catalogue.
- The v1.0.6 catalogue version marker forces a one-time full NVD baseline when upgrading from older sync metadata that did not prove a complete import.
- NVD pagination advances by the number of records actually returned and raises an explicit error if an empty page appears before `totalResults`.
- GitHub Advisory uses a full cursor-paginated reviewed-advisory baseline, then a modified-date incremental sync with a two-day overlap.
- FIRST EPSS imports the daily complete CSV feed and records its feed date and model version.

### Daily sync reliability
- `Sync all` runs sources in a deterministic sequence so NVD baseline data is present before EPSS enrichment.
- Each source sync is wrapped independently; a failed source is recorded as failed without preventing later feeds from running.
- Exploit-DB source metadata records exploit/shellcode totals, source URLs and catalogue refresh time.
- A cached Exploit-DB CSV can keep the database usable during an upstream outage, but the source is marked `degraded` so stale data is not presented as fresh.

### UI changes
- Threat Hunt separates CVE Catalogue, Other Advisories and Exploit Database.
- The Exploit-DB record count card navigates directly to the Exploit Database tab.
- The CVE catalogue clarifies that it is not the full Exploit-DB listing; users are directed to the Exploit Database tab to browse all entries.
- CVE and Exploit-DB entries expose explicit View actions and row selection for detail panels.

### Database migration
- Additive startup migration adds `exploit_records.source_record` to existing databases without dropping tables or volumes.
- No destructive database reset is required. Do not run `docker compose down -v` during upgrade.

## Validation performed
- Python bytecode compilation passed.
- Backend tests: 17 passed, 1 skipped (the optional API route test is skipped when the `croniter` runtime dependency is not installed in the local test environment).
- Frontend TSX transpile syntax check passed.
- Docker Compose YAML parse and ZIP integrity are checked during packaging.
- Full Docker image build and browser E2E tests have not been executed in this environment.

## Source notes
- Exploit-DB is an external public-exploit catalogue, separate from vulnerability advisories. The upstream official repository is updated daily and publishes separate exploit and shellcode indexes.
- The number of records changes as the upstream catalogue is updated; the UI count is read from imported database rows and is not hard-coded.
- Exact upstream fields are retained as provided. If an old entry has no verification, application link, CVE reference, or tag, the UI displays it as unavailable rather than inventing data.
