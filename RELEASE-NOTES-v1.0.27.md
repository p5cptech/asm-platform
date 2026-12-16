# ADR ASM v1.0.27

## Network ASM scope, audit, reporting and snapshots

- Network ASM scope registration now supports either a CIDR/subnet, an explicit list of IP addresses with mandatory per-IP descriptions, or a CIDR with an additional documented IP list.
- IP-list-only scopes are supported without a synthetic CIDR. The API validates every requested address against the exact approved IP list; CIDR targets must remain inside the approved subnet. Each assessment is limited to 256 addresses.
- Nmap accepts a comma-separated target list from an approved IP-list scope and passes only individually authorized IPs to the worker. Discovered hosts outside the approved list are excluded from persisted inventory.
- Vendor audit now includes a per-IP record (vendor fingerprint, observed services, audit state and observations) even when no vendor-specific observation is raised.
- Optional read-only SNMP audit records per-IP outcomes, including accepted public community, no response, timeout and missing `snmpget` tool. A negative probe is not treated as proof that SNMP is disabled or secure.
- Every parsed Network Assessment run creates an immutable `NetworkSnapshot` with point-in-time device/service inventory, summary, per-IP Vendor audit and SNMP audit evidence. Snapshot records are available under Network ASM → Snapshots.
- Network ASM → Vendor & SNMP Audit displays scope and IP context and offers a professional landscape report. Use the browser print dialog and select **Save as PDF**.
- Traffic capture and single-target credential assessment can use an explicitly listed IP in an IP-list-only scope.
- Additive startup migrations add the scope `targets` and `description` fields, permit nullable CIDR for explicit-IP scopes, and widen assessment target storage for comma-separated IP lists. Existing scan history and persistent database volumes are retained.

## Validation

- `python -m compileall -q backend/app backend/tests`: passed.
- `PYTHONPATH=backend pytest -q backend/tests`: 66 passed, 1 skipped.
- TypeScript TSX syntax transpilation: 0 parser diagnostics.
- Full frontend type-check/production build was not run because frontend dependencies are not installed in this build environment. Run `npm ci && npm run build` in the deployment/build environment to verify the complete frontend build.
