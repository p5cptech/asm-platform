# ADR ASM v1.0.32

## Vulnerabilities — grouped by service version
- New default **By service version** view groups detected CVEs by the observed
  product+version (e.g. `PHP 5.3.5`, `OpenSSH 7.2p2`), showing the affected
  hosts, the worst CVE/CVSS, KEV/exploit counts and a severity breakdown.
- Added a severity quick-filter chip row. The previous *By domain* and *All CVEs*
  views remain available.

## Self-service registration & password reset (admin approval)
- Sign-in page gains **Request an account** and **Forgot password** flows.
  Submitted passwords are PBKDF2-hashed at submission; the plaintext is never
  stored and nothing takes effect until an administrator approves it.
- **User & RBAC** gains an approval queue: review registrations and resets, set
  the granted role, and approve/reject. Approving a reset revokes the user's
  existing sessions. Requests expire after 7 days; reset requests give an
  identical response whether or not the account exists (no username enumeration);
  per-IP rate limiting applies. Every decision is written to the audit log.
- New endpoints: `POST /api/v1/auth/register-requests`, `POST /api/v1/auth/reset-requests`,
  `GET /api/v1/auth/users/requests`, and `.../requests/{id}/approve|reject`.

## SNMP audit — read all communities & full device information
- New **Run SNMP Audit** (Network → SNMP Audit) performs read-only SNMP
  (GET/GETBULK) against an administrator-approved scope. The operator supplies
  their community strings; `public`/`private` are always tried so default
  communities are flagged. Every responding community is recorded per device.
- With *Collect full device information*, each device is read for: system group,
  interfaces (name/alias/type/MAC/admin+oper status/speed), IP addresses, ARP /
  LLDP neighbours, and hardware inventory (model/serial/firmware). A per-device
  details modal shows all of it, and the Network Inventory device rows link to it.
- A device answering on a default community raises a high-severity finding.
- New models `snmp_audits` and `network_device_snmp`; endpoints under
  `/api/v1/network/snmp-audits` and `GET /api/v1/network/devices/{id}`.

Data persists across `docker compose down/up` via the existing named volumes
(`postgres_data`, `artifacts_data`); only `docker compose down -v` clears them.
