#!/bin/sh
# Запуск ZAP лаборатории NULLTRACE (T-015, D-019).
#
# - Домашний каталог — tmpfs (сессии, конфигурация и временные данные не сохраняются).
# - Ключ API читается из файла секрета и записывается во временный файл конфигурации в tmpfs
#   (-configfile): ключа нет в аргументах процесса и в `docker inspect`. Значение не печатается.
# - Конфигурация журнала подготавливается до запуска (см. log4j2.properties).
# - Режим daemon без UI; -silent — без проверки обновлений и обращений вовне.
set -eu
umask 077
KEY_FILE="${ZAP_API_KEY_FILE:-/run/secrets/zap_api_key}"
HEAP="${ZAP_HEAP:-1024m}"
case "${HEAP}" in
  [1-9][0-9][0-9]m | [1-9][0-9][0-9][0-9]m) ;;
  *) echo "start-zap: invalid ZAP_HEAP" >&2; exit 2 ;;
esac
if ! grep -Eqx '[A-Za-z0-9]{32,128}' "${KEY_FILE}" 2>/dev/null; then
  echo "start-zap: API key file is missing or invalid" >&2
  exit 2
fi
mkdir -p "${HOME}/.ZAP"
cp /zap/nulltrace/log4j2.properties "${HOME}/.ZAP/log4j2.properties"
CONF="${HOME}/.ZAP/nulltrace-api.conf"
{ printf 'api.key='; tr -d '\n' < "${KEY_FILE}"; printf '\n'; } > "${CONF}"
exec zap.sh -daemon -silent "-Xmx${HEAP}" -host 0.0.0.0 -port 8090 -configfile "${CONF}" \
  -config 'api.addrs.addr.name=.*' -config api.addrs.addr.regex=true
