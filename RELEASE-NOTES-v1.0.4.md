# PERIMETER ASM v1.0.4

## Build fix: Katana / go-tree-sitter

The Go scanner builder now enables CGO and installs the Debian `build-essential` toolchain. Katana's JavaScript parsing dependency (`github.com/smacker/go-tree-sitter`) uses CGO; with `CGO_ENABLED=0`, its cgo-backed `Node` and JavaScript grammar sources are excluded, causing errors such as `undefined: Node` and `build constraints exclude all Go files`.

Changes:
- `CGO_ENABLED=1` in the Go tool-builder stage.
- Install `build-essential` to provide GCC and libc development headers.
- Keep Go builder and runtime on Debian Bookworm for glibc compatibility.
- Retain Nmap as the port and service discovery engine; Naabu remains removed.
- No `libpcap-dev` is installed because Naabu is not part of this toolchain.
- Scanner versions and application behavior are otherwise unchanged from v1.0.3.

## Upgrade notes

1. Preserve `.env` and existing Docker volumes.
2. Replace the project source with this release, or apply the updated `backend/Dockerfile` to the existing v1.0.3 project.
3. Rebuild the services that use the backend image:

   ```bash
   docker compose build --no-cache api scan-worker intel-worker scheduler
   docker compose up -d --force-recreate api scan-worker intel-worker scheduler
   ```

4. Check the services and logs:

   ```bash
   docker compose ps
   docker compose logs --tail=100 scan-worker scheduler
   ```

Do not run `docker compose down -v`; it may delete persistent database and broker data.

## Validation scope

The Dockerfile and Compose configuration were inspected and syntax-checked in the packaging environment. A complete Docker image build was not run in this environment, so verify the image build on the deployment host.
