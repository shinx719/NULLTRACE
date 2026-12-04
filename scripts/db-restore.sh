#!/usr/bin/env bash
# Восстановление SQLite NULLTRACE из резервной копии (T-020 §15, ревью PR #13 J1). Из корня репозитория:
#   bash scripts/db-restore.sh ПУТЬ_К_КОПИИ.db [КАТАЛОГ_ОТКАТА]   # по умолчанию ./backups
#   CHECK_ONLY=1 bash scripts/db-restore.sh ПУТЬ_К_КОПИИ.db        # только проверить копию
# Переменные: PROJECT (по умолчанию nulltrace), COMPOSE_FILES (по умолчанию compose.yaml).
#
# Вся проверка и замена выполняются модулем backend `nulltrace.db.restore` в одноразовом контейнере migrate
# (без сети, корневая ФС только для чтения, без capabilities) — описание шагов в его docstring:
# блокировка управляющего процесса → проверка копии (integrity_check, foreign_key_check, ревизия Alembic известна
# образу) → временная БД в volume, миграции на ней, повторная проверка схемы → проверенная копия текущей БД для
# отката → замена одной транзакцией SQLite → проверка. Рабочая БД изменяется только после всех проверок; при
# отказе она остаётся прежней (или возвращается из копии для отката), успех не сообщается, код выхода ≠ 0.
#
# Копия текущей БД для отката (`nulltrace-rollback-<время>.db`) переносится в КАТАЛОГ_ОТКАТА и сверяется по
# SHA-256; откат — тем же скриптом с этим файлом. Копии содержат все данные NULLTRACE — не публиковать и не
# коммитить. Запуск backend во время восстановления невозможен (его блокирует та же блокировка).
set -euo pipefail
PROJECT="${PROJECT:-nulltrace}"
read -r -a CF <<<"${COMPOSE_FILES:-compose.yaml}"
FILES=(); for f in "${CF[@]}"; do FILES+=(-f "$f"); done
dc() { docker compose --progress quiet -p "${PROJECT}" "${FILES[@]}" "$@"; }
SRC="${1:?укажите файл резервной копии}"
DEST="${2:-backups}"
[ -f "${SRC}" ] || { echo "нет файла ${SRC}" >&2; exit 1; }
UPLOAD=".restore-upload-$(date -u +%Y%m%dT%H%M%SZ)-$$-${RANDOM}.db"
ENV_ARGS=()
# Внедрение отказов — только для изолированных тестов (compose-persistence-check.sh).
if [ -n "${NULLTRACE_RESTORE_FAULT:-}" ]; then ENV_ARGS=(-e "NULLTRACE_RESTORE_FAULT=${NULLTRACE_RESTORE_FAULT}"); fi
py() { dc run --rm --no-deps -T "${ENV_ARGS[@]}" --entrypoint python migrate "$@"; }

remove_in_volume() {
  py - "$1" <<'PY'
import os, sys
name = sys.argv[1]
if "/" in name or not name.startswith((".restore-upload-", "nulltrace-rollback-")):
    sys.exit("недопустимое имя")
for suffix in ("", "-journal"):
    path = f"/data/{name}{suffix}"
    if os.path.exists(path):
        os.remove(path)
PY
}

STOPPED=0
finish() {
  local rc=$?
  set +e
  remove_in_volume "${UPLOAD}" >/dev/null 2>&1
  if [ "${STOPPED}" -eq 1 ]; then
    dc up --detach --wait --wait-timeout 120 >/dev/null 2>&1 || { echo "ВНИМАНИЕ: стек не запустился" >&2; rc=1; }
  fi
  if [ "${rc}" -ne 0 ]; then echo "ВОССТАНОВЛЕНИЕ НЕ ВЫПОЛНЕНО (код ${rc})" >&2; fi
  exit "${rc}"
}
trap finish EXIT

dc cp "${SRC}" "backend:/data/${UPLOAD}" >/dev/null
if [ "${CHECK_ONLY:-0}" = "1" ]; then
  py -m nulltrace.db.restore check "/data/${UPLOAD}"
  exit 0
fi

dc stop backend frontend >/dev/null
STOPPED=1
out="$(py -m nulltrace.db.restore restore "/data/${UPLOAD}" --remove-source)"
printf '%s\n' "${out}"
if [[ "${out}" =~ ROLLBACK=(nulltrace-rollback-[0-9TZ]+\.db)\ SHA256=([0-9a-f]{64}) ]]; then
  rb="${BASH_REMATCH[1]}"
  sha="${BASH_REMATCH[2]}"
  mkdir -p "${DEST}"
  dc cp "backend:/data/${rb}" "${DEST}/${rb}" >/dev/null
  [ "$(sha256sum "${DEST}/${rb}" | cut -d' ' -f1)" = "${sha}" ] || {
    echo "копия для отката в ${DEST} не совпадает по SHA-256 — оставлена в volume: ${rb}" >&2
    exit 2
  }
  remove_in_volume "${rb}"
  echo "копия прежнего состояния для отката: ${DEST}/${rb} (SHA-256 сверена)"
fi
