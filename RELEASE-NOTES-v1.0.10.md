# PERIMETER ASM v1.0.10

## Fixes
- Fixed duplicate `asset_group_memberships` inserts during a scan when the same hostname is discovered more than once in a SQLAlchemy session with `autoflush=False`.
- Flushes a newly-added group/asset membership immediately so later discovery passes in the same transaction can query and reuse it.

## Upgrade
- Replace the application files with this release and rebuild/restart the application containers.
- Existing database data is retained; no schema migration is required.
