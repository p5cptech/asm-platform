# ADR ASM v1.0.18

## Live scan output
- Raised the CLI process output ceiling to 999,999 lines.
- Scan detail API returns up to 999,999 persisted log lines and supports incremental retrieval with `after_log_id`.
- The scan drawer merges incremental output and retains up to 999,999 lines instead of silently trimming at 1,000.

## Full Scan coverage and inventories
- Every previously inventoried, in-scope subdomain is reset and re-probed on Full Scan so the Alive Subdomains number represents fresh observations rather than stale status from prior runs.
- HTTPx seed URLs remain bound to the hostname that was probed even when a redirect points to a shared or out-of-scope identity provider.
- URL inventory API response ceiling raised from 2,000 to 999,999 rows; both URLs and Directories tabs use this endpoint. This prevents busy hosts from consuming the entire response window and hiding later hostnames.
- Every HTTP-live hostname is guaranteed a canonical `https://hostname/` seed URL when HTTPx/cURL did not persist one, so a host is not omitted from URLs merely because a crawler produced no extra endpoints.
- cURL now verifies every DNS-resolved in-scope subdomain over HTTPS with an HTTP fallback, even when HTTPx returned only a partial set. WhatWeb, WAF fingerprinting, and Dirsearch/FFUF then attempt all eligible HTTP-live hosts instead of applying prior host-count caps. Per-host request rate, timeouts, and authorization scope validation remain.
- Full Scan logs distinct-host coverage counters for HTTP-live hosts, hosts represented in URL inventory, hosts with directory hits, and hosts with service evidence. The URLs tab now has an HTTP-live host coverage table; the Directories tab lists every eligible host with hits/no-hits/failed status; and the Services tab lists live/resolved hosts even when no open service was observed.
- Nmap evidence is associated to all known in-scope hostname aliases sharing the same resolved IP. A service observation on a shared IP is shown against those aliases with explicit shared-IP evidence metadata.
- Nmap evidence counters report resolved hostname records, unique IP targets, hosts with open-service evidence, and service records.
- Web Full Scan Nmap remains `nmap -sV -v <target>` using Nmap's default common TCP ports. It is not an all-port scan. Network ASM uses the separate `nmap -sV -v -p- --open -oX - <authorized-CIDR>` profile across TCP ports 1–65535.

## Network ASM SNMP
- The optional read-only SNMPv2c `public` community verification runs against every Nmap-up host in the selected authorized Network Assessment target. There is no separate 64-address SNMP cap.
- The overall Network Assessment target remains limited to 256 addresses per job and must be contained in an explicitly authorized Network Scope.
- The separate 64-address restriction still applies to Traffic Capture only; it is not an SNMP restriction. The SNMP check runs for every Nmap-up host in the authorized assessment, up to the assessment-wide 256-address boundary.
- Network assessment logs retain up to 999,999 entries and include progress for each SNMP host.

## Upgrade
```bash
docker compose up -d --build
```

Do not run `docker compose down -v` unless intentionally deleting persistent volumes.
