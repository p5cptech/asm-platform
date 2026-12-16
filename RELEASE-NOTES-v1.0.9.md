# PERIMETER ASM v1.0.9

## Full Scan inventory reliability

This release addresses missing directory, crawler, service, and technology inventory reported after v1.0.8.

### Changes

- Nmap XML is written to a separate temporary file; verbose stdout is streamed to the execution console independently. The XML parser receives uncorrupted XML and stores open-port service/version observations.
- Nmap result association supports hosts that do not include hostnames in XML by mapping Nmap IP addresses to existing DNS/HTTP asset IP observations.
- Nmap service name/product/version observations populate `services` and relevant `technologies` records.
- HTTPx and DNSx IP parsing normalizes scalar strings and lists to valid IP addresses.
- If HTTPx returns no live URLs, Full Scan attempts the scoped cURL crawl on DNS-resolved assets (and authorized root domains as a fallback), attempting HTTPS then HTTP. The live URL set is refreshed after cURL before web crawling.
- Katana is explicitly started when in-scope HTTP targets are responsive. Waybackurls and GAU remain independent passive stages. WhatWeb, Wafw00f, Dirsearch, and Nuclei run after a live HTTP service is established.
- Individual web stages capture exceptions, log the error, and continue with remaining Full Scan stages.
- WhatWeb is parsed from its native JSON log. Dirsearch supports JSON document, JSONL and common text report layouts.
- A dedicated **Directories** tab displays Dirsearch URL observations.
- Raw Nmap output artifacts are labelled `application/xml` and remain stored in PostgreSQL with other scan artifacts.

### Important operation notes

- Nmap operates on unique IPs already discovered by DNSx/HTTPx. If no valid IP is recorded, Nmap is intentionally skipped and the reason is logged.
- Katana/WhatWeb/Dirsearch/Nuclei require at least one responsive, in-scope HTTP endpoint. A host that does not respond to HTTPx or the cURL retry is not crawled.
- The Nmap profile remains bounded by configured port count, batch size, per-host timeout, batch timeout and stage deadline. It does not scan every TCP port by default.
- Directory discovery is limited by `dirsearch_max_hosts` (default 10, maximum 25), per-host runtime and request rate. Findings based on sensitive paths are potential observations and require analyst validation.
- A stage failure is visible in Scan Logs and `result_summary.stage_errors`; it must not be interpreted as a successful empty scan.

### Validation performed

- Backend test suite: 41 passed, 1 skipped.
- Python bytecode compilation: passed.
- Docker Compose YAML validation: passed.
- Frontend dependency install/build could not be completed in the build environment because npm registry access timed out.
- Full Docker image build and live end-to-end scan were not run in this environment; verify tool availability inside the deployed `scan-worker` and confirm actual Full Scan logs after deployment.
