# PERIMETER ASM v1.0.2

## Changes

### Asset Groups are generated from scan history
- Removed the manual **Create Asset Group** workflow from the Asset Groups page.
- Removed manual **Add host** membership from the group subdomain inventory.
- A first Full Scan accepts a root domain and an explicit authorization confirmation.
- The scan worker creates the Asset Group and authorized root-domain scope when the job starts.
- A later scan for the same authorized root domain reuses the existing group.
- Root domain, discovered subdomains, services, URLs, technologies, findings, and scan history remain associated with that root-domain group.
- Added a per-group **Scan History** tab and scan-count / last-scan summary fields.
- Added a PostgreSQL advisory transaction lock around first-time group generation to reduce duplicate groups when two first scans for the same root run concurrently.

### `Failed to fetch` / browser-to-API connectivity
- Frontend API calls now use same-origin relative `/api/*` paths by default.
- Nginx in the web container proxies `/api/*` and `/health` to FastAPI over the private Docker Compose network.
- Added SSE-safe proxy settings (`proxy_buffering off` and extended read timeout).
- Vite development server proxies `/api` and `/health` to the local FastAPI service.
- Added an API health check to the API container and made the web service wait for the API health check.
- Frontend error messages now identify the API/proxy endpoint rather than showing only a generic browser `Failed to fetch` message.
- The top navigation reports API availability based on successful API loading.

## Upgrade

1. Keep the existing `.env` file and Docker volumes.
2. Replace the application source with this release.
3. Rebuild and recreate the affected services:

   ```bash
   docker compose build --no-cache web api scan-worker intel-worker scheduler
   docker compose up -d --force-recreate api web scan-worker intel-worker scheduler
   ```

4. Verify the application:

   ```bash
   docker compose ps
   curl -i http://127.0.0.1:3000/health
   docker compose logs --tail=100 api web scan-worker
   ```

Do not use `docker compose down -v`; that removes persistent database and artifact volumes.

## Verification performed for this package

- Backend Python syntax compilation.
- Backend automated tests: 6 passed.
- SQLite integration check for first-time group creation and reusing an existing root domain.
- FastAPI route inspection confirms Asset Groups are read-only through the group collection API; no manual group creation endpoint is registered.
- Frontend TypeScript/JSX syntax transpilation.
- Docker Compose YAML parsing.

A full Docker image build and browser test were not run in the packaging environment. Docker image pulls still require working network connectivity to the configured container registry.
