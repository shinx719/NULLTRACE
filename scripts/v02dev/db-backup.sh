#!/usr/bin/env bash
# Резервная копия БД разработки v0.2.0 (T-024): проект nulltrace-v02dev, каталог backups-v02dev.
#   bash scripts/v02dev/db-backup.sh [КАТАЛОГ]      # по умолчанию ./backups-v02dev; только внутри него
# Гарантии те же, что у dc.sh: КАТАЛОГ проверяется по каноническому пути (после разрешения ссылок) — только
# КОРЕНЬ/backups-v02dev или вложенный; конфигурация Compose проверяется и передаётся скрипту v0.1.0
# scripts/db-backup.sh как единственный файл (проверенная = выполняемая). Каталог backups и проект nulltrace
# v0.1.0 не используются.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
cd "${V02_ROOT}"
DEST="${1:-backups-v02dev}"
python3 -I scripts/v02dev/compose_guard.py path --root "${V02_ROOT}" --base backups-v02dev "${DEST}" >/dev/null
trap v02dev_cleanup EXIT
v02dev_prepare compose.yaml compose.v02dev.yaml
rc=0
PROJECT="${V02_PROJECT}" COMPOSE_FILES="${CHECKED}" bash scripts/db-backup.sh "${DEST}" || rc=$?
exit "${rc}"
