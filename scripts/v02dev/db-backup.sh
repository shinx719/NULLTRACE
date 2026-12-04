#!/usr/bin/env bash
# Резервная копия БД разработки v0.2.0 (T-024): проект nulltrace-v02dev, каталог backups-v02dev.
# Рабочий проект nulltrace и каталог backups v0.1.0 не используются.
#   bash scripts/v02dev/db-backup.sh [КАТАЛОГ]      # по умолчанию ./backups-v02dev
set -euo pipefail
cd "$(dirname "$0")/../.."
DEST="${1:-backups-v02dev}"
case "${DEST}" in backups|backups/|./backups|./backups/) echo "ОТКАЗ: каталог backups принадлежит v0.1.0" >&2; exit 1;; esac
PROJECT=nulltrace-v02dev COMPOSE_FILES="compose.yaml compose.v02dev.yaml" exec bash scripts/db-backup.sh "${DEST}"
