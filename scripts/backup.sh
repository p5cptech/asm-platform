#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${ROOT_DIR}/backups"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${BACKUP_DIR}"

cd "${ROOT_DIR}"
docker compose exec -T postgres pg_dump -U asm -d asm --format=custom > "${BACKUP_DIR}/postgres-${STAMP}.dump"
docker compose exec -T api tar -czf - -C /app artifacts > "${BACKUP_DIR}/artifacts-${STAMP}.tar.gz"
sha256sum "${BACKUP_DIR}/postgres-${STAMP}.dump" "${BACKUP_DIR}/artifacts-${STAMP}.tar.gz" > "${BACKUP_DIR}/SHA256SUMS-${STAMP}.txt"

echo "Backup completed: ${BACKUP_DIR}"
