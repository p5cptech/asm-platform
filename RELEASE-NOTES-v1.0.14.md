# PERIMETER ASM v1.0.14

## Asset Group usability and inventory improvements

- Added search and context filters across Asset Group domain tabs: Subdomains, Services, URLs, Directories, Technologies, Findings, Scan History, and Scope.
- Directory HTTP status values now use distinct colors: 2xx success, 3xx redirect, 4xx client error, and 5xx server error.
- Technology inventory is grouped into the requested Wappalyzer-style category columns, with detected product versions/values shown per hostname.
- Technology category metadata is exposed by the asset API and includes CMS, frameworks, analytics, CDN, databases, web servers, security, maps, advertising, CI, and other requested categories.
- Full Scan HTTP crawling now records common HTTP security headers (including HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and Cross-Origin policies) as technology evidence. Missing headers are marked as `Missing`/potential rather than automatically raised as vulnerabilities.
- ADR Group Hostname Inventory is scoped to the group's authorized root domains and now includes a Root Domain column.
- HTTP status colors are also applied in hostname inventory and subdomain lists.

## Database

No schema migration is required. Existing persisted scan data is retained. New header observations are added to the existing `technologies` table during subsequent Full Scans.

## Upgrade

```bash
docker compose up -d --build
```

Do not run `docker compose down -v` when retaining existing database volumes.
