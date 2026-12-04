#!/usr/bin/env bash
# Восстановление БД разработки v0.2.0 (T-024): проект nulltrace-v02dev, каталог отката backups-v02dev.
#   bash scripts/v02dev/db-restore.sh ПУТЬ_К_КОПИИ.db [КАТАЛОГ_ОТКАТА]
set -euo pipefail
cd "$(dirname "$0")/../.."
SRC="${1:?укажите файл резервной копии}"
DEST="${2:-backups-v02dev}"
case "${DEST}" in backups|backups/|./backups|./backups/) echo "ОТКАЗ: каталог backups принадлежит v0.1.0" >&2; exit 1;; esac
PROJECT=nulltrace-v02dev COMPOSE_FILES="compose.yaml compose.v02dev.yaml" exec bash scripts/db-restore.sh "${SRC}" "${DEST}"
