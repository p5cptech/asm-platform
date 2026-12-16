# PERIMETER ASM v1.0.7 — Release Notes

## Purpose

This release addresses the empty URLs, Technologies, and group Findings views reported after Full Scan. The earlier Full Scan implementation stopped after Subfinder, DNSx, HTTPx, and Nmap; it did not invoke Katana, Waybackurls, GAU, WhatWeb, or Nuclei as part of the Full Scan workflow. Katana also used a non-standard JSON flag, and the group Findings tab was a static placeholder.

## Changes

### Full Scan workflow
- Added bounded cURL same-scope HTTP crawling after HTTP probing. It fetches pages without automatically following redirects, validates every extracted link against authorized roots, and records URL, status, content type, remote IP, `Server`, and `X-Powered-By` evidence.
- Added server-header normalization for Apache, nginx, OpenResty, IIS, LiteSpeed, Caddy, Gunicorn, Kestrel, Tomcat, Jetty, PHP and other disclosed application runtimes.
- Corrected Katana to JSONL output and multiple-target list mode. Enables JavaScript endpoint parsing and `robots.txt`/sitemap crawling while retaining root-domain scope.
- Runs Waybackurls and GAU for each authorized root domain and stores only URLs within scope.
- Runs WhatWeb across live HTTP URLs and Wafw00f against a bounded set of live hosts.
- Added Dirsearch 0.4.3 to the worker image. Runs with 5 threads, max 5 requests/second by default, one retry, a 5-second request timeout and 90-second per-host budget. Full Scan limits directory discovery to the first 10 live hosts.
- Runs Nuclei after endpoint discovery against a deduplicated, capped set of up to 300 live-root and discovered endpoint URLs using the existing non-intrusive tag/severity profile.
- Tool output streaming now uses a reader queue so silent tools still obey the configured timeout instead of blocking indefinitely while `readline()` waits for output.
- cURL requests support compressed HTTP responses and an individual page timeout is logged as a page-level warning instead of aborting all remaining hosts.

### Nmap
- Uses `nmap -sV -v -oX - <target>`; batch scans use `-iL <target-file>`. The parser extracts the XML portion even when verbose text is present before/after the XML document.
- Nmap service/product/version observations are also added to the Technology inventory when a product is disclosed. HTTP services identified as Apache/nginx/IIS/etc. also populate the Asset `web_server` field.
- Uses Nmap's default TCP port selection; it is no longer restricted to `--top-ports 100`.

### UI and API
- Added `GET /api/v1/asset-groups/{group_id}/findings`.
- Asset Group → Findings now displays real scanner observations linked to assets in that group.
- Tool Registry now exposes cURL and Dirsearch in Individual Tool Execution.
- Updated application and frontend version to 1.0.7.

## Safety and limits

- All active tools are dispatched only after authorized root scope validation.
- cURL does not automatically follow redirects; redirect and extracted links are queued only after same-scope validation.
- Katana is kept in registrable-domain scope (`-fs rdn`).
- Dirsearch and cURL have bounded rates, concurrency/page counts and per-host limits to reduce unintended load.
- Directory findings for sensitive paths are marked as potential and require analyst validation; a successful HTTP response is not itself proof of data exposure.
- Nuclei findings are scanner observations and are not guaranteed to exist on every scanned host. An empty Findings list can still be a valid result if no templates match.

## Upgrade

1. Back up PostgreSQL, `.env`, and the artifacts volume.
2. Extract the 1.0.7 source over the existing project directory, keeping `.env` and the existing Compose project/volumes.
3. Rebuild the application images:

```bash
docker compose build --progress=plain --no-cache api scan-worker intel-worker scheduler web
```

4. Recreate services:

```bash
docker compose up -d --force-recreate api scan-worker intel-worker scheduler web
```

5. Verify tool availability in the actual worker container:

```bash
docker compose exec scan-worker sh -lc 'for t in subfinder httpx nmap curl katana waybackurls gau whatweb wafw00f dirsearch nuclei; do printf "%-14s" "$t"; command -v "$t" || true; done'
```

6. Start a Full Scan only against an authorized root domain, open Execution Console, and confirm each stage writes logs. Check Asset Group → URLs, Technologies, Services, and Findings after completion.

Do not run `docker compose down -v`; it can delete persistent data. Full Docker build and browser end-to-end tests were not run in the authoring environment; validate build and runtime on the deployment host.
