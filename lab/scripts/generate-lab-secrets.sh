#!/usr/bin/env bash
# Генерация локальных секретов лаборатории (D-012, D-019).
#
# Файлы создаются вне Git (каталог lab/.secrets в .gitignore) со случайными значениями:
#   - lab_credentials.json — учебные учётные данные (training-app и lab-runner);
#   - zap_api_key — ключ API ZAP (ZAP и lab-runner).
# Значения не печатаются. Существующие файлы не перезаписываются без --force.
#
# Использование (из корня репозитория):
#   bash lab/scripts/generate-lab-secrets.sh [--force]
#   bash lab/scripts/generate-lab-secrets.sh --remove   # удалить (например, после CI)
# Каталог — LAB_SECRETS_DIR (по умолчанию lab/.secrets — v0.1.0). Разработка v0.2.0 (T-024):
#   LAB_SECRETS_DIR=lab/.secrets-v02dev bash lab/scripts/generate-lab-secrets.sh
set -euo pipefail

DIR="${LAB_SECRETS_DIR:-lab/.secrets}"
case "${DIR}" in lab/.secrets|lab/.secrets-v02dev) ;; *) echo "FAIL: недопустимый LAB_SECRETS_DIR" >&2; exit 1;; esac
FILE="${DIR}/lab_credentials.json"
KEY_FILE="${DIR}/zap_api_key"

if [ "${1:-}" = "--remove" ]; then
  rm -f "${FILE}" "${KEY_FILE}"
  echo "OK:   ${FILE} и ${KEY_FILE} удалены"
  exit 0
fi

umask 077
mkdir -p "${DIR}"
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }

if [ -e "${KEY_FILE}" ] && [ "${1:-}" != "--force" ]; then
  echo "OK:   ${KEY_FILE} уже существует (для замены: --force)"
else
  key="$(rand 48)"
  [ "${#key}" -eq 48 ] || { echo "FAIL: не удалось сгенерировать ключ" >&2; exit 1; }
  printf '%s\n' "${key}" > "${KEY_FILE}.tmp"
  chmod 0444 "${KEY_FILE}.tmp"  # читают процессы ZAP (uid 1000) и lab-runner (uid 10002)
  mv -f "${KEY_FILE}.tmp" "${KEY_FILE}"
  unset key
  echo "OK:   ${KEY_FILE} создан (значение не выводится)"
fi

if [ -e "${FILE}" ] && [ "${1:-}" != "--force" ]; then
  echo "OK:   ${FILE} уже существует (для замены: --force)"
  exit 0
fi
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
