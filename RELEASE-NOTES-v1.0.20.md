# ADR ASM v1.0.20

## Changes
- Services submenu now lists every subdomain in the selected Asset Group in a host-level inventory, including hosts without open-service records or resolved IP addresses.
- Open service details are shown in a separate table so hosts with no open ports are not mistaken for missing inventory.
- Added host inventory filters for all hosts, hosts with open services, hosts without service evidence, and hosts without a resolved IP.
- Pinned `setuptools<81` in the backend image alongside Dirsearch 0.4.3 so the legacy `pkg_resources` import remains available in Python 3.12 containers.

## Notes
- The host inventory is based on persisted Asset Group subdomain records. A resolved IP means the host is eligible for the Web ASM Nmap IP-target stage; absence of open-service evidence is not represented as a confirmed closed-port result.
- No database schema change is required. Existing PostgreSQL scan data is retained.

## Upgrade
Run `docker compose up -d --build`. Do not run `docker compose down -v` when persistent scan data must be retained.
