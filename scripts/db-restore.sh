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
#
# Исходы (ревью PR #13 J1b):
#   0 — восстановлено; стек запускается.
#   1 (и другие коды без маркера) — безопасный отказ (рабочая БД прежняя или возвращена и проверена); стек
#       запускается с прежними данными.
#   3 — СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО: возврат не удался или не подтверждён, либо процесс прерван после начала замены
#       (в volume остался маркер `.restore-commit-pending`). Стек НЕ запускается; копия для отката выгружается
#       в КАТАЛОГ_ОТКАТА и остаётся в volume; выводится инструкция оператору.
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
RB_RE='ROLLBACK=(nulltrace-rollback-[0-9TZ]+\.db) SHA256=([0-9a-f]{64})'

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

# Содержимое маркера незавершённой замены (пустой вывод — маркера нет).
read_pending() {
  py - <<'PY'
import os
path = "/data/.restore-commit-pending"
if os.path.exists(path):
    with open(path, encoding="ascii", errors="replace") as fh:
        print(fh.read().strip() or "ROLLBACK=?")
PY
}

# Копия для отката из volume → DEST со сверкой SHA-256 (имя и хэш — из вывода модуля или маркера).
export_rollback() {
  mkdir -p "${DEST}"
  dc cp "backend:/data/$1" "${DEST}/$1" >/dev/null || return 1
  [ "$(sha256sum "${DEST}/$1" | cut -d' ' -f1)" = "$2" ]
}

STOPPED=0
NO_START=0
finish() {
  local rc=$?
  set +e
  remove_in_volume "${UPLOAD}" >/dev/null 2>&1
  if [ "${NO_START}" -eq 1 ]; then
    echo "backend и frontend НЕ запущены: состояние рабочей БД не определено (см. инструкцию выше)" >&2
  elif [ "${STOPPED}" -eq 1 ]; then
    # Любой путь к автоматическому запуску (в т. ч. прерывание самого скрипта) — только без маркера.
    if [ -n "$(read_pending 2>/dev/null || echo 'ROLLBACK=?')" ]; then
      echo "СОСТОЯНИЕ РАБОЧЕЙ БД НЕ ОПРЕДЕЛЕНО (маркер .restore-commit-pending): backend и frontend НЕ запущены;" \
        "см. docs/release/OPERATIONS.md §5" >&2
      [ "${rc}" -ne 0 ] || rc=3
    else
      dc up --detach --wait --wait-timeout 120 >/dev/null 2>&1 || { echo "ВНИМАНИЕ: стек не запустился" >&2; rc=1; }
    fi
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
rc=0
out="$(py -m nulltrace.db.restore restore "/data/${UPLOAD}" --remove-source)" || rc=$?
printf '%s\n' "${out}"
if [ "${rc}" -ne 0 ]; then
  # Маркер записывается на диск до начала замены и снимается только после проверенного результата. Нет маркера
  # и код не 3 — замена не начиналась (в т. ч. аварийное завершение до неё): рабочая БД прежняя, отказ безопасен.
  # Иначе (код 3, оставшийся маркер, сбой чтения маркера) состояние рабочей БД не определено.
  pending="$(read_pending)" || pending="ROLLBACK=?"
  if [ "${rc}" -ne 3 ] && [ -z "${pending}" ]; then exit "${rc}"; fi
  NO_START=1
  {
    echo "СОСТОЯНИЕ РАБОЧЕЙ БД НЕ ОПРЕДЕЛЕНО (код ${rc}; маркер: ${pending:-нет})."
    if [[ "${pending}" =~ ${RB_RE} ]]; then
      rb="${BASH_REMATCH[1]}"
      if export_rollback "${rb}" "${BASH_REMATCH[2]}"; then
        echo "Копия прежнего состояния: ${DEST}/${rb} (SHA-256 сверена); она же оставлена в volume."
      else
        echo "Копия прежнего состояния оставлена в volume: ${rb} (выгрузить не удалось или SHA-256 не совпал)."
      fi
      echo "Действия: не запускайте стек; верните прежнее состояние: bash scripts/db-restore.sh ${DEST}/${rb}"
    else
      echo "Копии для отката нет (до восстановления рабочей БД не было или маркер не прочитан)."
      echo "Действия: не запускайте стек; повторите восстановление из проверенной копии."
    fi
    echo "Успешное восстановление снимает маркер и запускает стек. Подробно — docs/release/OPERATIONS.md §5."
  } >&2
  exit 3
fi
if [[ "${out}" =~ ${RB_RE} ]]; then
  rb="${BASH_REMATCH[1]}"
  export_rollback "${rb}" "${BASH_REMATCH[2]}" || {
    echo "копия для отката в ${DEST} не совпадает по SHA-256 — оставлена в volume: ${rb}" >&2
    exit 2
  }
  remove_in_volume "${rb}"
  echo "копия прежнего состояния для отката: ${DEST}/${rb} (SHA-256 сверена)"
fi
