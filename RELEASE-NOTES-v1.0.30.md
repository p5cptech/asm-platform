# ADR ASM v1.0.30

## Modern UI layer
- New `modern.css` visual layer: glass panels, gradient accents, refined tables, severity colours, hover states and responsive layouts.

## Technologies — compact per subdomain
- One compact row per hostname with small brand-icon badges (name + version) and a technology count.
- Click a row to expand version, category, confidence, source evidence and observation time.
- Per-technology **Check CVEs** button shows the CVE exposure of that exact product/version.
- Asset API now returns technology `id`, `evidence` and `observed_at`.

## Asset Group → URLs
- Extension filters: All, JavaScript, CSS, Images, Documents, Fonts, Other (with counts).
- Duplicate URLs (fragment/case/default-port normalised) are merged in the view.
- **Download** (single file), **Download Selected** (ZIP, max 200) and **Export URL List** (CSV/TXT).
- New `POST /api/v1/asset-groups/{id}/urls/download`: server-side fetch restricted to the group's active authorized root domains (re-validated on every redirect, max 3), blocks loopback/link-local/reserved addresses, 25 MB per file / 150 MB per batch. Failed, skipped and duplicate URLs are listed in `_manifest.json`; downloads are written to the activity log.

## Vulnerabilities populated from Threat Hunt
- The Vulnerabilities view now merges scanner-confirmed CVEs **and** technology/version correlations (`AssetIntelMatch`) produced by the Threat Hunt engine, labelled `technology_correlation` and requiring analyst validation.
- New hero summary (severity distribution, scanner vs correlation split, KEV, exploit, top assets, vulnerable technologies), detail modal with full CVE intelligence/evidence, and CSV / JSON / PDF export.
- Correlation fix: NVD publishes nginx under vendor `f5`; known CPE vendor aliases are now accepted so nginx versions correlate correctly.

## Threat Hunt
- New **Technology → CVE Lookup** (`GET /api/v1/threat-hunt/technology-cves?product=&version=&mode=auto|branch|exact`). A two-part version such as `5.3` checks every 5.3.x release (branch mode).
- Global Threat Hunt Search: results are clickable (CVE, Exploit-DB, IOC/ATT&CK, asset, technology and finding details). Queries like `php 5.3` or `nginx/1.17.10` also return a technology→CVE summary.
- New `GET /api/v1/findings/{id}`.

## Reports
- Report page with Executive Summary (PDF), Vulnerability Report (PDF/CSV/JSON), Asset & Technology Inventory (PDF/CSV), Findings Register (CSV) and Threat Hunt Intelligence (JSON). Generated reports are listed in a per-browser history.

## Validation
- Backend: 72 tests passed (5 new in `tests/test_technology_cve_lookup.py`).
- Frontend: `tsc --noEmit` clean and `vite build` succeeded.
