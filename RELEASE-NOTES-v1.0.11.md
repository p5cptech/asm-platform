# PERIMETER ASM v1.0.11

## Full Scan reliability and ADR-style reporting

### Fixed
- Asset-group membership creation is now idempotent and conflict-safe. PostgreSQL uses `ON CONFLICT ON CONSTRAINT uq_group_asset DO NOTHING`; SQLite tests use the equivalent conflict target. This prevents both repeated same-session discoveries and concurrent workers from inserting duplicate `(group_id, asset_id)` rows.
- Directory discovery no longer stops immediately when Dirsearch is unavailable. Full Scan attempts Dirsearch and uses FFUF as a bounded fallback when Dirsearch fails or returns no parsed paths.
- Directory results from both Dirsearch and FFUF are persisted in the discovered URL inventory and included in the Directories view and report counts.

### Added
- FFUF is installed in the scanner image and registered as an individual CLI adapter.
- HTML `<meta name="generator">` and versioned common JavaScript asset references (jQuery, Bootstrap, React, Vue, Angular and Lodash) are recorded as technology evidence by the scoped cURL crawler.
- HTTPx technology labels with embedded version strings are normalized into product/version observations.
- New `GET /api/v1/asset-groups/{group_id}/report` endpoint returns ADR-style group KPIs, severity counts, per-port host counts, unique technology versions, and a detailed hostname inventory.
- Asset Group **Report** tab includes alive 2xx–3xx subdomains, TLS/SSL and CDN indicators, findings/vulnerability counts, DNS-resolved assets, ports, technology stack and hostname grade.
- Hostname rows can be opened to inspect full asset details, technology evidence, services and findings.
- Dashboard refreshes active scan state every five seconds and shows the current stage derived from the latest persisted scan log.
- Alive-subdomain counters only count non-root hosts with HTTP 2xx–3xx responses.

### Persistence and rebuild
- PostgreSQL, RabbitMQ, Redis and artifacts remain on named Docker volumes.
- Rebuild with `docker compose up -d --build`; this does not remove named volumes. Do not run `docker compose down -v` unless intentionally deleting persistent data.

### Validation
- Backend automated tests: 43 passed, 1 skipped.
- Python compile check passed.
- Frontend production build and full Docker image build were not run in this environment; run the build commands below in the deployment environment before promoting to production.
