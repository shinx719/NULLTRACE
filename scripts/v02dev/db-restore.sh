#!/usr/bin/env bash
# Восстановление БД разработки v0.2.0 (T-024): проект nulltrace-v02dev, каталог отката backups-v02dev.
#   bash scripts/v02dev/db-restore.sh ПУТЬ_К_КОПИИ.db [КАТАЛОГ_ОТКАТА]   # по умолчанию ./backups-v02dev
# Гарантии те же, что у dc.sh и db-backup.sh: КАТАЛОГ_ОТКАТА — только КОРЕНЬ/backups-v02dev или вложенный
# (канонический путь); конфигурация Compose проверяется и передаётся scripts/db-restore.sh v0.1.0 как
# единственный файл. Исходы и коды — как у scripts/db-restore.sh (0, 1, 2, 3).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
cd "${V02_ROOT}"
SRC="${1:?укажите файл резервной копии}"
DEST="${2:-backups-v02dev}"
python3 -I scripts/v02dev/compose_guard.py path --root "${V02_ROOT}" --base backups-v02dev "${DEST}" >/dev/null
trap v02dev_cleanup EXIT
v02dev_prepare compose.yaml compose.v02dev.yaml
rc=0
PROJECT="${V02_PROJECT}" COMPOSE_FILES="${CHECKED}" bash scripts/db-restore.sh "${SRC}" "${DEST}" || rc=$?
exit "${rc}"
