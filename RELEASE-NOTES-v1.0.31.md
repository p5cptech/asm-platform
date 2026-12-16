# ADR ASM v1.0.31

## Network ASM — cleaner layout
- Tabs reorganised: Overview · Scopes · Inventory · Vendor Audit · SNMP Audit · PCAP Analyzer · Snapshots · History · Credential Assessment.
- **Inventory**: one row per device (IP, hostname/description, vendor/OS, open-port chips, SNMP community). Expand for the full service table plus SNMP and vendor-audit details.
- **Vendor Audit**: latest result per device as readable cards with severity-coloured observations and recommendations.
- **SNMP Audit**: KPIs (tested / accepted / no response), the community strings in use, and a table with **Community**, version, access, device response (sysDescr), result and assessment. Latest result per IP with optional full history. The network PDF report now includes the community column.
- SNMP probe now records the community tested for every host (also for no-response/timeout) and stores the sysDescr returned by devices that accept it.

## PCAP Analyzer (replaces "MODULE 02 — Traffic Monitoring & Capture" in the UI)
- Upload a `.pcap` / `.pcapng` (max 100 MB); analysed offline with tshark on the API host.
- Reports: overview KPIs, protocol distribution, server ports (cleartext flagged), hosts (IP/MAC/vendor/names), top talkers, conversations, DNS/LLMNR/NBNS/mDNS names, TLS SNI, HTTP requests, syslog, **SNMP community strings** (shown in full), cleartext credentials (secrets masked).
- Security observations with severity and recommendation: SNMP communities in cleartext, cleartext credentials, ARP spoofing indicators, LLMNR/NBNS poisoning risk, WPAD lookups, mDNS/SSDP disclosure, DHCPv6 (mitm6) risk, cleartext syslog, legacy TLS, NTLM, ARP sweeps, L2 control traffic.
- Export JSON / PDF, download the original capture, delete analysis.
- API: `GET/POST /api/v1/network/pcap-analyses`, `GET/DELETE /api/v1/network/pcap-analyses/{id}`, `GET …/{id}/download`. New table `pcap_analyses`. Backend image installs `tshark`; web nginx allows 105 MB request bodies on `/api/`.
- The live traffic-capture backend endpoints and history are kept for existing data but removed from the UI.

## Asset Group → Services
- Services are shown **per host**: one row per subdomain with IP and port/product chips; expand for port, service, product, version and observation time. Filters: open services / none / unresolved; expand-all.

## Asset Group → Technologies — no duplicates
- One technology per canonical product per host: `Apache` + `Apache httpd` → **Apache**; `Dovecot imapd` + `Dovecot pop3d` → **Dovecot**; `Exim smtpd` → **Exim**. The most specific version and strongest confidence are kept; sources are merged.
- Bare Nmap service labels reported as products (e.g. `infowave`, `radsec`) are no longer listed as technologies.
- Applied to the asset API, Asset Group report and unique-technology counts.

## Vulnerabilities from Services + Technologies
- New correlation engine (`services/inventory_cve.py`) derives CVEs from every asset's Service versions (Nmap) and Technology versions (fingerprints) using NVD affected-CPE ranges; one catalogue scan per product instead of loading the full catalogue. Used by scans, `/intel/correlate` and the new `POST /api/v1/vulnerabilities/rebuild?group_id=`.
- Untriaged matches that no longer correspond to an observed version are removed on rebuild; triaged matches are preserved.
- Vulnerabilities page: **By domain** view (Asset Group → domain → CVEs with severity counts), asset-group filter, source filter (Services / Technologies / Scanner), source tags such as `Service · 22/tcp ssh`, and a **Rebuild from Services & Technologies** button.

## Validation
- Backend tests: see packaging run (new `tests/test_network_inventory_v1031.py`, including a synthetic PCAP with an SNMP `public` community).
- Frontend: `tsc --noEmit` clean, `vite build` succeeded.

## Hotfix — scan jobs failing at the correlation step
- Symptom: `operator does not exist: json <> json` followed by `InFailedSqlTransaction`, marking a completed Full/Vulnerability Scan as failed.
- Cause: workers were still running the legacy correlation (`cpe_matches != []` on a PostgreSQL JSON column) and the scanner logged the warning without rolling back the aborted transaction.
- Fix: scan evidence is committed before correlation; correlation now uses `correlate_inventory(db, group_id=…)` limited to the scanned Asset Group; on failure the session is rolled back and the scan still completes with a warning. Legacy filter fixed (`cpe_matches::text != '[]'`). Workers rebuilt and restarted.
