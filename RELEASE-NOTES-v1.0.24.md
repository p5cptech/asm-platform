# ADR ASM v1.0.24

## Implemented
- Asset Group Report inventory heading now uses the authorized root domain name.
- Completed scans create immutable inventory snapshots with hostname, IP, HTTP status, services, technology evidence and active findings. Snapshot records include new/removed/changed host deltas and are available through `GET /api/v1/asset-groups/{id}/snapshots`.
- Added direct single/multiple subdomain scan endpoint and UI. Targets are normalized and must belong to an authorized root domain; this path bypasses passive subdomain enumeration and feeds the supplied hostnames into the normal scan pipeline.
- Network Assessment Nmap no longer has a hard-coded 900-second subprocess timeout. XML remains on stdout and is parsed after completion.
- TCPDump supports up to 30 minutes, full packet snap length (`-s 0`), writes PCAP to the artifacts volume and receives SIGINT at the duration boundary to flush/close the capture.
- Scan history deletion is Administrator-only, rejects queued/running jobs, removes job logs/artifacts and records an audit event. A two-step confirmation modal is shown in the UI. Asset inventory and snapshots are retained; snapshot scan-job references are detached.
- Technology rows use compact colored category marks and category badges.

## Operational notes
- Database table `asset_snapshots` is created by the existing SQLAlchemy `Base.metadata.create_all` startup path; no destructive migration or volume reset is required.
- Full-packet PCAP can contain credentials, session tokens and personal data. Restrict access, retain only as long as authorized, and protect downloaded evidence.
- Network Assessment target remains constrained to the selected authorized CIDR and 256-address job boundary.
- Nmap may take longer than 15 minutes on a /24 full-port/version scan; it is intentionally not killed by an application-level 900-second timeout.
- Snapshot comparison begins with the first completed scan after upgrade; prior historical scans are not retroactively snapshotted.
