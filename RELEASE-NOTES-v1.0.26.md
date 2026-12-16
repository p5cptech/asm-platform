# ADR ASM v1.0.26

## Asset Group deletion

- Added a red **Delete Asset Group** button to the Asset Group detail header, aligned with Refresh, Direct Subdomain Scan, Vulnerability Scan, and Full Scan.
- The action is rendered only for the Administrator role and requires explicit confirmation in a modal.
- The API independently enforces Administrator authorization.
- Deletion removes the selected group, its scope entries, snapshots, schedules, completed scan history, scan logs, and scan artifacts.
- Assets shared with another Asset Group are preserved. Unshared assets and their findings are removed.
- Deletion is rejected while the group has queued or running scan jobs.
- An `asset_group_deleted` event is written to Activity & Audit.

## Upgrade safety

No database volume reset or destructive migration is required. Do not run `docker compose down -v`.
