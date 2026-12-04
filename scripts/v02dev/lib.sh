# shellcheck shell=bash
# Общая часть обёрток разработки v0.2.0 (T-024, REQ-117): проверенная итоговая конфигурация Compose.
#
# v02dev_prepare ФАЙЛ... — строит итоговую конфигурацию (`docker compose config --format json`) для проекта
# nulltrace-v02dev, проверяет её (compose_guard.py config: проект, теги, порты, канонические пути секретов,
# bind mounts, volume, сети) и убеждается, что повторное чтение проверенного файла даёт ту же конфигурацию.
# Результат — путь в $CHECKED (файл 0600 в корне worktree, вне Git). Обёртки выполняют команды Compose
# ТОЛЬКО с этим файлом (-p nulltrace-v02dev --project-directory КОРЕНЬ -f $CHECKED): проверенная и
# выполняемая конфигурации совпадают, переменные окружения и .env после проверки на неё не влияют.
# v02dev_cleanup — удаляет временные файлы (вызывать в trap EXIT).
#
# Защита от случайных ошибок, а не от намеренного обхода администратором Docker.

V02_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
V02_PROJECT="nulltrace-v02dev"
CHECKED=""

v02dev_cleanup() {
  if [ -n "${CHECKED}" ]; then rm -f "${CHECKED}" "${CHECKED}.again"; fi
}

v02dev_prepare() {
  case "${V02_ROOT}" in
    *[[:space:]]*) echo "ОТКАЗ: путь к каталогу разработки содержит пробелы" >&2; return 1 ;;
  esac
  if [ -n "${COMPOSE_PROJECT_NAME:-}" ] && [ "${COMPOSE_PROJECT_NAME}" != "${V02_PROJECT}" ]; then
    echo "ОТКАЗ: COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME} (ожидается ${V02_PROJECT})" >&2
    return 1
  fi
  local files=() f
  for f in "$@"; do files+=(-f "${V02_ROOT}/${f}"); done
  CHECKED="$(mktemp "${V02_ROOT}/.compose-v02dev-checked.XXXXXX")"
  chmod 600 "${CHECKED}"
  docker compose -p "${V02_PROJECT}" --project-directory "${V02_ROOT}" "${files[@]}" config --format json \
    > "${CHECKED}" || { echo "ОТКАЗ: конфигурация Compose не построена" >&2; return 1; }
  python3 -I "${V02_ROOT}/scripts/v02dev/compose_guard.py" config --root "${V02_ROOT}" < "${CHECKED}" >/dev/null \
    || return 1
  docker compose -p "${V02_PROJECT}" --project-directory "${V02_ROOT}" -f "${CHECKED}" config --format json \
    > "${CHECKED}.again" || { echo "ОТКАЗ: проверенная конфигурация не читается" >&2; return 1; }
  python3 -I -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])) != json.load(open(sys.argv[2])))' \
    "${CHECKED}" "${CHECKED}.again" \
    || { echo "ОТКАЗ: проверенная конфигурация меняется при повторном чтении" >&2; return 1; }
  rm -f "${CHECKED}.again"
}

v02dev_compose() {  # команда Compose строго с проверенной конфигурацией
  docker compose -p "${V02_PROJECT}" --project-directory "${V02_ROOT}" -f "${CHECKED}" "$@"
}
