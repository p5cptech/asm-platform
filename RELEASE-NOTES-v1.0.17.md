# ADR ASM v1.0.17

## Fixes
- Fixed the backend image build so unsupported file capabilities or symlinked binaries do not make `apt-get install` fail. Capability assignment is attempted only for regular, non-symlink binaries and degrades with a build warning if the build filesystem does not support file capabilities.
- Network ASM Nmap scans all TCP ports with `-p-` and reports open ports only with `--open`, retaining service/version detection and XML parsing.
- The Web ASM / Full Scan Nmap profile remains `nmap -sV -v <target>` and is not changed by this Network ASM-specific update.

## Network ASM Nmap profile
```bash
nmap -sV -v -p- --open -oX - <authorized-target>
```

The target remains restricted to the active, authorized Network Scope. Network Assessment keeps the existing maximum of 256 IP addresses per job and its configured execution timeout; full-port service detection can take substantially longer than a default-port scan.

## Upgrade
```bash
docker compose up -d --build
```

Do not run `docker compose down -v` unless intentionally deleting persistent data.
