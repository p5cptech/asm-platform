# ADR ASM — Database retention and SQL-only deletion

## What is persisted

The Compose stack uses named volumes for PostgreSQL, RabbitMQ, Redis, scan artifacts and the Exploit-DB cache. Normalized asset inventory and intelligence records are database rows. Each scanner stage stores its raw CLI output as a gzip-compressed BLOB in PostgreSQL `scan_artifacts`, linked to the corresponding `scan_jobs` row. Scan logs are in `scan_logs`.

`docker compose down` stops/removes containers but keeps named volumes. `docker compose up -d` reuses those volumes. **Do not run `docker compose down -v`** unless the intention is to delete all named volumes, including PostgreSQL. Rebuilding images or recreating containers does not clear PostgreSQL rows.

## Inspect scan history and raw artifacts

```bash
docker compose exec postgres psql -U asm -d asm
```

```sql
-- Most recent scan jobs
SELECT id, job_type, target, status, created_at, started_at, finished_at
FROM scan_jobs
ORDER BY id DESC
LIMIT 30;

-- Raw output sizes by scan and tool
SELECT job_id, tool_name, COUNT(*) AS artifacts,
       SUM(original_size) AS raw_bytes, SUM(compressed_size) AS stored_bytes
FROM scan_artifacts
GROUP BY job_id, tool_name
ORDER BY job_id DESC, tool_name;
```

## Delete one scan job's history and raw artifacts

Replace `123` with the job ID. `scan_logs` and `scan_artifacts` reference `scan_jobs` with `ON DELETE CASCADE`, so deleting the parent job removes those job-specific rows.

```sql
BEGIN;
DELETE FROM scan_jobs WHERE id = 123;
COMMIT;
```

This does **not** delete normalized assets or findings from the group inventory: those observations are aggregated across scans and are not currently attributed to one single job. Keep them when later scans may still rely on the asset history.

## Clear all scan-derived inventory (SQL only)

This destructive operation clears current scan inventory, findings, scan history, logs, and raw output. It preserves asset-group definitions/scopes, global threat intelligence, vulnerabilities catalogued from external feeds, schedules, users/settings and source sync history. Run only after taking a database backup.

```sql
BEGIN;
DELETE FROM asset_intel_matches;
DELETE FROM findings;
DELETE FROM discovered_urls;
DELETE FROM services;
DELETE FROM technologies;
DELETE FROM asset_relations;
DELETE FROM asset_group_memberships;
DELETE FROM assets;
DELETE FROM scan_artifacts;
DELETE FROM scan_logs;
DELETE FROM scan_jobs;
COMMIT;
```

Asset Groups remain as generated root-domain containers. To remove a particular group and its scope, memberships and cascading assets, perform a separate reviewed SQL delete against `asset_groups`; do not delete the group if you intend to retain authorization history.

## Backup before destructive SQL

```bash
mkdir -p backups
docker compose exec -T postgres pg_dump -U asm -d asm > backups/asm-$(date +%Y%m%d-%H%M%S).sql
```
