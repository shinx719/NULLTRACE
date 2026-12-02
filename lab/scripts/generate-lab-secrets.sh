#!/usr/bin/env bash
# Генерация локальных учебных учётных данных лаборатории (D-012).
#
# Файл lab/.secrets/lab_credentials.json создаётся вне Git (каталог в .gitignore) со случайными
# значениями. Значения не печатаются. Существующий файл не перезаписывается без --force.
# Монтируется только в training-app и lab-runner (compose.lab.yaml), только для чтения.
#
# Использование (из корня репозитория):
#   bash lab/scripts/generate-lab-secrets.sh [--force]
#   bash lab/scripts/generate-lab-secrets.sh --remove   # удалить (например, после CI)
set -euo pipefail

DIR="lab/.secrets"
FILE="${DIR}/lab_credentials.json"

if [ "${1:-}" = "--remove" ]; then
  rm -f "${FILE}"
  echo "OK:   ${FILE} удалён"
  exit 0
fi

if [ -e "${FILE}" ] && [ "${1:-}" != "--force" ]; then
  echo "OK:   ${FILE} уже существует (для замены: --force)"
  exit 0
fi

umask 077
mkdir -p "${DIR}"
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
user="trainee-$(rand 8 | tr 'A-Z' 'a-z')"
pass="$(rand 32)"
[ "${#pass}" -eq 32 ] || { echo "FAIL: не удалось сгенерировать значение" >&2; exit 1; }
printf '{"username":"%s","password":"%s"}\n' "${user}" "${pass}" > "${FILE}.tmp"
# Файл читают процессы контейнеров с другими uid (10002, 10003): права на чтение для всех.
# Доступ к нему имеют только контейнеры, в которые он смонтирован, а каталог закрыт (0700).
chmod 0444 "${FILE}.tmp"
mv -f "${FILE}.tmp" "${FILE}"
unset user pass
echo "OK:   ${FILE} создан (значения не выводятся)"
