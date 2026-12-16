# PERIMETER ASM v1.0.12

## Discovered URL duplicate-insert fix

### Fixed
- Fixed PostgreSQL `uq_discovered_urls_url_key` violations when multiple scanner stages discover the same URL (for example cURL, HTTPx, Katana, and archive sources).
- Replaced the unsafe SELECT-then-INSERT path with atomic PostgreSQL and SQLite `INSERT ... ON CONFLICT DO NOTHING ... RETURNING` operations keyed on the unique URL.
- Existing URL observations are refreshed with the latest source, HTTP method, status code, content type, evidence, asset association, and `last_seen` timestamp.
- Duplicate discoveries no longer trigger a failed SQLAlchemy flush or leave the session in the rolled-back transaction state.
- Preserved the existing URL uniqueness model and database schema; no migration is required.

### Validation
- Backend test suite: 45 passed, 1 skipped.
- Added regression tests for repeated URL discovery from multiple scanner sources and continued database work after duplicate observations.
- Python syntax compilation passed.

### Upgrade
- Rebuild services with `docker compose up -d --build`.
- Existing PostgreSQL data remains in the named volume. Do not use `docker compose down -v` unless you intend to delete persistent volumes.
