#!/usr/bin/env bash
# Безопасный вывод журналов лаборатории (ревью PR #6, C4, D3; T-015).
#
# Печатает `docker compose logs` всех сервисов, заменяя учебные логин и пароль и ключ API ZAP из
# локальных файлов секретов на <REDACTED>. Закрытый отказ: если файл секрета отсутствует, повреждён
# или содержит недопустимые значения, журналы НЕ выводятся и скрипт завершается с ошибкой. Значения
# секретов не передаются через аргументы командной строки и не печатаются. Используется в CI вместо
# сырого вывода журналов при провале проверок.
#
# Запуск из корня репозитория: bash lab/scripts/safe-logs.sh
# LAB_SECRET_FILE — учебные учётные данные (по умолчанию lab/.secrets/lab_credentials.json);
# LAB_ZAP_KEY_FILE — ключ API ZAP (по умолчанию lab/.secrets/zap_api_key).
set -euo pipefail

SECRET="${LAB_SECRET_FILE:-lab/.secrets/lab_credentials.json}"
ZAP_KEY="${LAB_ZAP_KEY_FILE:-lab/.secrets/zap_api_key}"
SCAN="$(dirname "$0")/secret_scan.py"

if ! python3 -I "${SCAN}" validate "${SECRET}" "${ZAP_KEY}" >/dev/null; then
  echo "FAIL: секреты лаборатории недоступны или некорректны — журналы не выводятся" >&2
  exit 2
fi
docker compose -f compose.yaml -f compose.lab.yaml logs --no-color 2>&1 \
  | python3 -I "${SCAN}" redact "${SECRET}" "${ZAP_KEY}"
