# ADR ASM v1.0.19

## Changes
- Execution Console displays the newest log entries first, ordered by log ID descending.
- ADR logo is presented as a circular mark with a circularly clipped image overlay; ADR brand text is white.
- Technology Inventory is simplified to hostname and technology/version only; removed legacy wide-matrix table styling.
- Web ASM Nmap keeps the default common TCP port profile and emits XML to stdout (`-oX -`) alongside `-sV -v` so service/version parsing is deterministic. This does not enable full-port scanning; Network ASM retains its separate full-port profile.

## Upgrade
Run `docker compose up -d --build`. Do not run `docker compose down -v` if persistent data must be retained.
