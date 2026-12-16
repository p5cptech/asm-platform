# PERIMETER ASM v1.0.3 Release Notes

## Scanner changes

- Removed Naabu from the approved tool registry and Docker build.
- Nmap is now the port/service discovery tool for Full Scan and Individual Tool Execution.
- Nmap runs in unprivileged TCP connect mode (`-sT`) with service/version detection (`-sV`), moderate timing (`-T3`), host discovery skipped for known inventory (`-Pn`), the configurable top-port set (default 100), open-port output and XML output for parsing.
- Batch Nmap results map back to in-scope hostnames and previously observed DNS/IP records. The parser updates existing service records instead of creating duplicates.

The Nmap command uses documented flags present in the operator-provided `nmap -h` output: TCP connect/SYN scan technique options, service/version detection, timing templates, `-Pn`, top-port selection, and XML output.

## CVE workflow separation

- **Threat Hunt** now shows the global CVE/advisory catalogue from NVD and other configured intelligence sources, along with CVSS, KEV, EPSS and exploit metadata.
- **Vulnerabilities** now shows CVEs actually extracted from scanner findings. Non-CVE scanner findings remain available under All Findings.
- Asset-to-product/version intelligence matches remain a potential exposure/correlation view under Threat Hunt. They are not mislabeled as confirmed scanner detections.
- Nuclei evidence stores CVE IDs, template ID, scanner job ID and classification/CVSS metadata where present.

## Intelligence ingestion fixes

- Upsert logic now flushes new canonical records inside a savepoint and recovers unique-key races. Exploit-DB rows referencing the same CVE reuse a single local CVE record.
- GitHub API rate-limit errors now return an actionable message recommending `GITHUB_TOKEN` instead of retrying an exhausted anonymous quota repeatedly.
- `intel_sources.status` is widened from `VARCHAR(24)` to `VARCHAR(48)`. PostgreSQL startup migration applies this change in place, fixing the OSV `awaiting_package_inventory` status truncation.

## Upgrade

1. Back up the project `.env` and database volume.
2. Extract this release over a clean project directory.
3. Keep the existing `.env` and PostgreSQL volume.
4. Rebuild and recreate the application services.

```bash
docker compose build --no-cache api scan-worker intel-worker scheduler web
docker compose up -d --force-recreate api scan-worker intel-worker scheduler web
```

Do not run `docker compose down -v`; that removes persistent volumes.

## Validation performed

- Python compile checks.
- Backend unit tests for Nmap output parsing, Nmap command construction, CVE extraction and menu data separation.
- Frontend production build, if the local Node toolchain is available.
- Docker Compose YAML validation where the Compose CLI is available.

A build/deployment on the target host is still required to verify the exact Docker Hub/network environment and production data.
