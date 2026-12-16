# PERIMETER ASM v1.0.5

## Build reliability: Go module download retries and proxy fallback

The v1.0.4 build error was a network failure while downloading the Go module `github.com/pierrec/lz4/v4@v4.1.21` from `proxy.golang.org` (`connection reset by peer`). This is not a Go source compilation error and does not indicate a problem with the host-installed scanner binaries.

Changes:
- Add a configurable `GOPROXY` build argument, defaulting to `goproxy.io`, then `proxy.golang.org`, then direct VCS download.
- Use Go's pipe-separated proxy fallback semantics so a failed proxy request can fall through to the next source.
- Retry each `go install` up to five times with increasing delays.
- Add BuildKit cache mounts for `/go/pkg/mod` and `/root/.cache/go-build` so downloaded modules and build cache persist across retries/rebuilds.
- Expose the proxy chain as `GO_GOPROXY` in `.env.example` and pass it to all Compose services that build the backend image.
- Keep `CGO_ENABLED=1` for Katana's `go-tree-sitter` dependency.
- Keep Nmap as the port/service scanner; Naabu remains removed.

## About binaries installed in WSL

The tools under `/home/<user>/go/bin` are installed on the WSL host. Docker build containers do not automatically see those files. This release continues to build scanner binaries inside the container so the resulting image is self-contained and reproducible. The host binaries can be used as a fallback only by explicitly copying/mounting them into the build/runtime context and checking their libc compatibility.

## Upgrade / rebuild

1. Preserve `.env` and existing Docker volumes.
2. Replace the project source with this release, or apply the updated `backend/Dockerfile`, `docker-compose.yml`, and `.env.example` to the current project.
3. Set `GO_GOPROXY` in `.env` to the default fallback chain, or select a reachable Go module proxy in your network.
4. Rebuild the backend image:

   ```bash
   docker compose build --progress=plain api scan-worker intel-worker scheduler
   ```

5. Recreate the backend services:

   ```bash
   docker compose up -d --force-recreate api scan-worker intel-worker scheduler
   ```

6. Verify service health and scanner availability:

   ```bash
   docker compose ps
   docker compose exec scan-worker sh -lc 'command -v subfinder httpx nuclei katana dnsx waybackurls gau nmap'
   ```

If a proxy is blocked by the network, test it from inside a Go builder container and change `GO_GOPROXY` accordingly. Do not disable Go checksum verification (`GOSUMDB`).

Do not run `docker compose down -v`; it may delete persistent database and broker data.

## Validation scope

The Dockerfile structure, Compose YAML, configuration propagation, retry logic, and archive contents were checked when packaging this release. A complete Docker build was not executed in this environment, so the final image build and registry reachability must be confirmed on the deployment host.
