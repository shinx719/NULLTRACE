#!/usr/bin/env bash
# Локальные учётные данные тестовой сессии синтетических стендов (T-024; D-025 п. 7, Q-007 — локальные слоты).
# Файлы вне Git (web/.secrets-v02dev в .gitignore), случайные значения, не печатаются.
#   bash web/scripts/generate-stand-secrets.sh [--force]
#   bash web/scripts/generate-stand-secrets.sh --remove
# Каталог — WEB_SECRETS_DIR (только web/.secrets-v02dev).
set -euo pipefail
cd "$(dirname "$0")/../.."
DIR="${WEB_SECRETS_DIR:-web/.secrets-v02dev}"
case "${DIR}" in web/.secrets-v02dev) ;; *) echo "FAIL: недопустимый WEB_SECRETS_DIR" >&2; exit 1;; esac
FILE="${DIR}/helpdesk/stand_credentials.json"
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
mkdir -p "$(dirname "${FILE}")"
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
user="tester-$(rand 8 | tr 'A-Z' 'a-z')"
pass="$(rand 32)"
[ "${#pass}" -eq 32 ] || { echo "FAIL: не удалось сгенерировать значение" >&2; exit 1; }
printf '{"username": "%s", "password": "%s"}\n' "${user}" "${pass}" > "${FILE}.tmp"
chmod 0444 "${FILE}.tmp"  # читает процесс стенда (uid 10022) через bind mount секрета
mv -f "${FILE}.tmp" "${FILE}"
unset user pass
echo "OK:   ${FILE} создан (значения не выводятся)"
