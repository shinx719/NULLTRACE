#!/usr/bin/env bash
# Безопасный вывод журналов лаборатории (ревью PR #6, C4, D3).
#
# Печатает `docker compose logs` всех сервисов, заменяя учебные логин и пароль из локального файла
# секрета на <REDACTED>. Закрытый отказ: если файл секрета отсутствует, повреждён или содержит
# недопустимые значения, журналы НЕ выводятся и скрипт завершается с ошибкой. Значения секрета не
# передаются через аргументы командной строки и не печатаются. Используется в CI вместо сырого
# вывода журналов при провале проверок.
#
# Запуск из корня репозитория: bash lab/scripts/safe-logs.sh
# LAB_SECRET_FILE — путь к файлу секрета (по умолчанию lab/.secrets/lab_credentials.json).
set -euo pipefail

SECRET="${LAB_SECRET_FILE:-lab/.secrets/lab_credentials.json}"
SCAN="$(dirname "$0")/secret_scan.py"

if ! python3 -I "${SCAN}" validate "${SECRET}" >/dev/null; then
  echo "FAIL: секрет лаборатории недоступен или некорректен — журналы не выводятся" >&2
  exit 2
fi
docker compose -f compose.yaml -f compose.lab.yaml logs --no-color 2>&1 \
  | python3 -I "${SCAN}" redact "${SECRET}"
